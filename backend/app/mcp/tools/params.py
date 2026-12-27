"""
Parameter types shared by the MCP tools.

Each alias carries the description the agent sees in the input schema.
"""

from typing import Annotated

from pydantic import Field

TargetId = Annotated[int, Field(description='Target id within the workspace (from target_list).')]

FindingId = Annotated[int, Field(description='Finding id within the workspace (from finding_list).')]

ScanId = Annotated[int, Field(description='Scan id within the workspace (from scan_list or scan_start).')]

AutopilotRunId = Annotated[int, Field(description='Autopilot run id (from autopilot_list or autopilot_start).')]

SignaturePk = Annotated[int, Field(description='Numeric signature primary key `id` (not the template id string).')]

FlowId = Annotated[int, Field(description='Flow id within the workspace (from flow_list).')]

ItemId = Annotated[int, Field(description='Held intercept item id (from intercept_list).')]

TabId = Annotated[int, Field(description='Repeater tab id within the workspace (from repeater_tab_list).')]

BodyChars = Annotated[int, Field(
    ge          = 0,
    le          = 1_000_000,
    description = 'Maximum characters of each body `content` to return; longer content is cut and flagged '
                  '`clipped`. Use flow_body to fetch the exact bytes.',
)]


TextArgument = Annotated[str, Field(description='Text sent exactly as given; omit for none.')]
"""
A free-text argument that may be omitted (default None).

Annotated as plain `str` on purpose: the SDK JSON-decodes string arguments
of any other annotation, which would turn a JSON request body into an
object and reject it.
"""
