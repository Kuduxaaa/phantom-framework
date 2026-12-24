"""
The research browser (`docs/guides/research-browser.md`).
"""

from typing import Annotated, List, Optional

from pydantic import StringConstraints

from app.schemas.common import ReadSchema, Schema, UTCDateTime
from app.schemas.files.file import FileRead


class BrowserSessionRead(ReadSchema):
    """
    A running research browser. The DevTools port is not exposed.
    """
    pid:        int
    profile:    str
    executable: str
    started_at: UTCDateTime


class BrowserStatus(ReadSchema):
    """
    Whether a browser can be launched, and which are running.

    Attributes:
        executable: The browser that would be launched, or None.
        headless: Launches run without a window.
        sessions: Running research browsers.
        profile: Whether a profile directory exists.
    """

    executable: Optional[str] = None
    headless:   bool = False
    sessions:   List[BrowserSessionRead]
    profile:    bool = False


class BrowserPage(ReadSchema):
    """
    An open tab of the research browser, linked to the traffic it made.

    Attributes:
        id: DevTools target id, used to take a screenshot of it.
        url: Address shown in the tab.
        title: Document title.
        flow_id: The latest captured GET of exactly this address in the
            workspace, None when none was captured (yet).
        host_flows: Captured exchanges with the tab's host in the workspace.
    """

    id:         str
    url:        str
    title:      str
    flow_id:    Optional[int] = None
    host_flows: int = 0


class BrowserCapture(Schema):
    """
    Take a screenshot of an open tab into the workspace's files, and
    optionally keep it as evidence of a finding.

    Attributes:
        page_id: The tab (`BrowserPage.id`).
        finding_id: Attach the screenshot to this finding, and link the
            tab's captured request to it.
        note: Why it matters; stored on the attachment and the link.
    """

    page_id:    Annotated[str, StringConstraints(min_length=1, max_length=128)]
    finding_id: Optional[int] = None
    note:       Optional[Annotated[str, StringConstraints(max_length=2000, strip_whitespace=True)]] = None


class BrowserCaptureRead(ReadSchema):
    """
    A screenshot taken from the research browser.

    Attributes:
        file: The PNG in the workspace's files.
        page: The tab it shows.
        attachment_id: Its attachment to the finding, if one was given.
        linked_flow_id: The captured request linked to the finding.
    """

    file:           FileRead
    page:           BrowserPage
    attachment_id:  Optional[int] = None
    linked_flow_id: Optional[int] = None
