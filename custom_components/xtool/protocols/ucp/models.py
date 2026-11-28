"""xTool C1 model metadata for UCP."""

from ..base import XtoolDeviceModel
from .coordinator import UCPCoordinator
from .protocol import UCPProtocol

XTOOL_C1_UCP = XtoolDeviceModel(
    model_id="C1",
    name="xTool C1",
    protocol_class=UCPProtocol,
    coordinator_class=UCPCoordinator,
    protocol_version="UCP",
    discovery_match=("DQ003", "C1"),
    is_read_only=True,
    has_bt_accessories=False,
)
