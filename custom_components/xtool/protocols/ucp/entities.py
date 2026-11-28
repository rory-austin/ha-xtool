"""Diagnostics for the UCP family; no unverified machine capabilities."""

from homeassistant.const import EntityCategory

from ...sensor import XtoolSensor, XtoolSensorEntityDescription


def build_ucp_sensors(coordinator):
    return [XtoolSensor(coordinator, XtoolSensorEntityDescription(
        key="ip_address",
        translation_key="ip_address",
        icon="mdi:ip-network",
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda _, coord: coord.host,
    ))]
