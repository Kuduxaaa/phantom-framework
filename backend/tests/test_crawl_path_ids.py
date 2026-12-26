"""
The crawler records a path segment as an injection point when it looks like
a record identifier (a number, a UUID, a hash, or a token mixing letters
and digits) and leaves plain route words and files alone, so a REST id in
the path is tested without probing every static route.
"""

from app.core.scanners.crawler import Crawler


def points_for(path: str) -> list:
    crawler = Crawler(None)
    crawler._extract_path_params(f'http://site.test{path}')

    return [(point['parameter'], point['value']) for point in crawler._path_points]


def test_a_numeric_segment_is_an_injection_point() -> None:
    assert points_for('/product/42/reviews') == [('path2', '42')]


def test_a_uuid_and_a_hash_are_injection_points() -> None:
    assert points_for('/orders/550e8400-e29b-41d4-a716-446655440000') == [('path2', '550e8400-e29b-41d4-a716-446655440000')]
    assert points_for('/files/deadbeefcafe1234') == [('path2', 'deadbeefcafe1234')]


def test_a_mixed_letter_digit_token_is_an_injection_point() -> None:
    assert points_for('/invoice/inv2024x') == [('path2', 'inv2024x')]


def test_plain_route_words_and_files_are_left_alone() -> None:
    assert points_for('/about/team') == []
    assert points_for('/api/v1/users') == []
    assert points_for('/docs/guide.html') == []
