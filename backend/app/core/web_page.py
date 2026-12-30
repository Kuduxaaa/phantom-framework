"""
The readable text of a web page: headings, paragraphs and the links in
them, without scripts, styles and markup.
"""

import re

from html.parser import HTMLParser
from typing import List, Optional, Tuple
from urllib.parse import urljoin


SKIPPED = frozenset({'script', 'style', 'noscript', 'template', 'svg', 'iframe', 'select'})

BLOCKS = frozenset({
    'address', 'article', 'aside', 'blockquote', 'br', 'dd', 'div', 'dl', 'dt', 'figure', 'footer', 'form', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
    'header', 'hr', 'li', 'main', 'nav', 'ol', 'p', 'pre', 'section', 'table', 'tr', 'ul',
})


class PageReader(HTMLParser):
    """
    Collects the text of a page and its title.
    """

    def __init__(self, base: str):
        super().__init__(convert_charrefs=True)

        self.base = base
        self.parts: List[str] = []
        self.title = ''
        self.skipping: Optional[str] = None
        self.nested = 0
        self.in_title = False
        self.link: Optional[str] = None

    def handle_starttag(self, tag: str, attrs) -> None:
        if self.skipping:
            self.nested += tag == self.skipping
            return

        if tag in SKIPPED:
            self.skipping, self.nested = tag, 1
        elif tag == 'title':
            self.in_title = True
        elif tag == 'a':
            href = dict(attrs).get('href') or ''
            self.link = self.absolute(href)
        elif tag in ('td', 'th'):
            self.parts.append(' ')
        elif tag in BLOCKS:
            self.parts.append('\n- ' if tag == 'li' else '\n')

    def handle_endtag(self, tag: str) -> None:
        if self.skipping:
            self.nested -= tag == self.skipping

            if not self.nested:
                self.skipping = None

            return

        if tag == 'title':
            self.in_title = False
        elif tag == 'a' and self.link:
            self.parts.append(f' <{self.link}>')
            self.link = None
        elif tag in BLOCKS:
            self.parts.append('\n')

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title += data
        elif not self.skipping:
            self.parts.append(data)

    def absolute(self, href: str) -> Optional[str]:
        try:
            address = urljoin(self.base, href)
        except ValueError:
            return None

        return address if href and not href.startswith('#') and address.startswith(('http://', 'https://')) else None


def page_text(markup: str, base: str) -> Tuple[str, str]:
    """
    The title and the text of a page.

    Args:
        markup: Its HTML.
        base: Its address, for relative links.
    """

    reader = PageReader(base)
    reader.feed(markup)
    reader.close()

    lines = (re.sub(r'[ \t\r\f\v\xa0]+', ' ', line).strip() for line in ''.join(reader.parts).split('\n'))
    text = re.sub(r'\n{3,}', '\n\n', '\n'.join(line for line in lines if line != '-'))

    return ' '.join(reader.title.split()), text.strip()
