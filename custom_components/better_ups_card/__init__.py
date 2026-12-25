"""Onboarding and controller-fetched firmware updates; native MQTT owns the device."""

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant

DOMAIN = "better_ups_card"
PLATFORMS: list[Platform] = [Platform.UPDATE]


async def _async_options_updated(hass: HomeAssistant, entry: ConfigEntry) -> None:
    await entry.runtime_data.async_refresh()


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Attach a firmware UpdateEntity without registering a duplicate device."""
    from .update import BetterUpsReleaseCoordinator

    coordinator = BetterUpsReleaseCoordinator(hass, entry)
    entry.runtime_data = coordinator
    await coordinator.async_refresh()
    entry.async_on_unload(entry.add_update_listener(_async_options_updated))
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Removing the entry never changes UPS or MQTT settings."""
    return await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
