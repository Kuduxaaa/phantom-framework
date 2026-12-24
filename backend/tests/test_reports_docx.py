"""
DOCX export: a real Word document built from the report's Markdown, with
headings, lists, tables and code kept, credentials masked like every
export, and no preview.
"""

import io

from docx import Document
from fastapi.testclient import TestClient

from app.core.reports.docx import markdown_to_docx
from tests.notes_support import JWT
from tests.reports_support import call, complete_pentest, engagement, report_url


MARKDOWN = """# Report

Intro with **bold**, *soft*, `code` and a [link](https://example.com).

## Steps

1. Open the page
2. Send the request
   - nested detail
- [x] checked
- [ ] open

| Host | Port |
| --- | --- |
| api.example.com | 443 |

```http
GET / HTTP/1.1
Host: example.com
```

> A quote that matters.
"""


def text_of(data: bytes) -> str:
    document = Document(io.BytesIO(data))
    parts = [paragraph.text for paragraph in document.paragraphs]

    for table in document.tables:
        parts.extend(cell.text for row in table.rows for cell in row.cells)

    return '\n'.join(parts)


def test_markdown_becomes_word_structure() -> None:
    data = markdown_to_docx(MARKDOWN, 'Test report')
    document = Document(io.BytesIO(data))
    styles = [paragraph.style.name for paragraph in document.paragraphs]
    text = text_of(data)

    assert document.core_properties.title == 'Test report'
    assert 'Heading 1' in styles and 'Heading 2' in styles
    assert 'List Number' in styles and 'List Bullet' in styles and 'List Bullet 2' in styles
    assert 'Intense Quote' in styles
    assert 'link (https://example.com)' in text
    assert '☒ checked' in text and '☐ open' in text
    assert 'api.example.com' in text and 'Host: example.com' in text
    assert any(run.bold and run.text == 'bold' for paragraph in document.paragraphs for run in paragraph.runs)


def test_docx_export_is_masked_and_not_previewed(client: TestClient, workspace: dict) -> None:
    data = engagement(client, workspace)
    report = complete_pentest(client, workspace, data)
    url = report_url(report['id'])

    call(client, 'PATCH', f'{url}/sections/{report["sections"][0]["id"]}', body=f'Token used: Authorization: Bearer {JWT}')

    exported = client.get(f'{url}/export', params={'format': 'docx'})

    assert exported.status_code == 200, exported.text
    assert exported.headers['content-type'].startswith('application/vnd.openxmlformats-officedocument.wordprocessingml.document')
    assert exported.headers['x-phantom-redacted'] == 'true'
    assert 'filename=' in exported.headers.get('content-disposition', '') and '.docx' in exported.headers['content-disposition']

    text = text_of(exported.content)

    assert JWT not in text and '••••' in text

    assert client.get(f'{url}/render', params={'format': 'docx'}).status_code == 422
