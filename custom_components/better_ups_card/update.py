"""Firmware UpdateEntity linked to the card's native MQTT device."""

import logging
from datetime import timedelta
from typing import Any

from homeassistant.components.update import (
    UpdateDeviceClass,
    UpdateEntity,
    UpdateEntityFeature,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import CONF_HOST
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import (
    CoordinatorEntity,
    DataUpdateCoordinator,
    UpdateFailed,
)

from . import DOMAIN
from .ota import OtaError, ReleaseInfo, fetch_latest_release, install_firmware

_LOGGER = logging.getLogger(__name__)
UPDATE_INTERVAL = timedelta(hours=6)


class BetterUpsReleaseCoordinator(DataUpdateCoordinator[ReleaseInfo | None]):
    """Poll public Pages metadata or GitHub Releases for firmware updates."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{entry.entry_id}_releases",
            config_entry=entry,
            update_interval=UPDATE_INTERVAL,
        )
        self.entry = entry

    async def _async_update_data(self) -> ReleaseInfo | None:
        options = self.entry.options
        try:
            return await fetch_latest_release(
                include_prereleases=bool(options.get("include_prereleases", False)),
                github_token=options.get("github_token", ""),
            )
        except OtaError as error:
            raise UpdateFailed(error.key) from error


def _auth_pair(options: dict[str, Any], user_key: str, pass_key: str) -> tuple[str, str]:
    user = options.get(user_key, "")
    password = options.get(pass_key, "")
    if not isinstance(user, str) or not isinstance(password, str) or not user or not password:
        raise HomeAssistantError(
            translation_domain=DOMAIN,
            translation_key="credentials_required",
        )
    return user, password


class BetterUpsFirmwareUpdateEntity(
    CoordinatorEntity[BetterUpsReleaseCoordinator],
    UpdateEntity,
):
    """Controller-fetched APP4 firmware update entity on the existing MQTT device."""

    _attr_has_entity_name = True
    _attr_translation_key = "firmware"
    _attr_device_class = UpdateDeviceClass.FIRMWARE
    _attr_device_info = None
    _attr_supported_features = (
        UpdateEntityFeature.INSTALL
        | UpdateEntityFeature.PROGRESS
        | UpdateEntityFeature.RELEASE_NOTES
    )

    def __init__(self, coordinator: BetterUpsReleaseCoordinator, entry: ConfigEntry) -> None:
        super().__init__(coordinator)
        self._entry = entry
        self._device_id = entry.unique_id or entry.entry_id
        self._attr_unique_id = f"{self._device_id}_firmware"
        self._attr_in_progress = False
        self._attr_update_percentage = None
        self._refresh_device_entry()

    def _find_mqtt_device(self) -> dr.DeviceEntry | None:
        registry = dr.async_get(self.coordinator.hass)
        devices = registry.async_get_devices(identifiers={("mqtt", self._device_id)})
        return next(iter(devices), None)

    def _refresh_device_entry(self) -> bool:
        previous = self.device_entry
        current = self._find_mqtt_device()
        self.device_entry = current
        return previous != current

    def _sync_registry_device(self) -> None:
        if not self.entity_id:
            return
        entity_reg = er.async_get(self.hass)
        reg_entry = entity_reg.async_get(self.entity_id)
        target_device_id = self.device_entry.id if self.device_entry else None
        if reg_entry is not None and reg_entry.device_id != target_device_id:
            self.registry_entry = entity_reg.async_update_entity(
                self.entity_id, device_id=target_device_id
            )

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self._refresh_device_entry()
        self._sync_registry_device()

        @callback
        def _on_device_updated(event: Event[dr.EventDeviceRegistryUpdatedData]) -> None:
            previous_version = self.installed_version
            changed = self._refresh_device_entry()
            if changed:
                self._sync_registry_device()
            if changed or self.installed_version != previous_version:
                self.async_write_ha_state()

        self.async_on_remove(
            self.hass.bus.async_listen(dr.EVENT_DEVICE_REGISTRY_UPDATED, _on_device_updated)
        )

    @property
    def installed_version(self) -> str | None:
        return self.device_entry.sw_version if self.device_entry else None

    @property
    def latest_version(self) -> str | None:
        return self.coordinator.data.firmware_version if self.coordinator.data else None

    @property
    def release_url(self) -> str | None:
        return self.coordinator.data.release_url if self.coordinator.data else None

    async def async_release_notes(self) -> str | None:
        release = self.coordinator.data
        if release is None:
            return None
        trust = "signed" if release.signed else "unsigned"
        return (
            f"Better UPS Card firmware {release.firmware_version} ({release.channel}, {trust}).\n\n"
            f"- Hardware revision: {release.hardware_revision or 'unknown'}\n"
            f"- Capsule SHA-256: `{release.capsule_sha256}`\n"
            f"- Payload SHA-256: `{release.payload_sha256}`"
        )

    async def async_install(self, version: str | None, backup: bool, **kwargs: Any) -> None:
        release = self.coordinator.data
        if release is None or (version is not None and version != release.firmware_version):
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="release_unavailable",
            )
        options = dict(self._entry.options)
        web_auth = _auth_pair(options, "ota_username", "ota_password")
        if options.get("use_same_recovery_credentials", True):
            recovery_auth = web_auth
        else:
            recovery_auth = _auth_pair(options, "recovery_username", "recovery_password")

        @callback
        def _progress(percent: int) -> None:
            self._attr_update_percentage = percent
            self.async_write_ha_state()

        self._attr_in_progress = True
        self._attr_update_percentage = 0
        self.async_write_ha_state()
        try:
            await install_firmware(
                self._entry.data[CONF_HOST],
                release,
                web_auth=web_auth,
                recovery_auth=recovery_auth,
                allow_unsigned=bool(options.get("allow_unsigned", False)),
                github_token=options.get("github_token", ""),
                progress=_progress,
            )
        except OtaError as error:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key=error.key,
            ) from error
        finally:
            self._attr_in_progress = False
            self._attr_update_percentage = None
            self.async_write_ha_state()


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Register the firmware update entity for a configured card."""
    coordinator: BetterUpsReleaseCoordinator = entry.runtime_data
    async_add_entities([BetterUpsFirmwareUpdateEntity(coordinator, entry)])
