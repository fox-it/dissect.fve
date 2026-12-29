from __future__ import annotations

from types import SimpleNamespace

import pytest

from dissect.fve.bde.bde import BitlockerStream
from dissect.fve.bde.eow import _iter_bitmap


@pytest.mark.parametrize(
    ("test_input", "expected"),
    [
        ((b"\xff", 8, 0, 8), [(1, 8)]),
        ((b"\xff", 8, 4, 4), [(1, 4)]),
        ((b"\x00", 8, 0, 8), [(0, 8)]),
        ((b"\x00", 8, 4, 4), [(0, 4)]),
        ((b"\xff\x00", 16, 0, 8), [(1, 8)]),
        ((b"\xff\x00", 16, 4, 8), [(1, 4), (0, 4)]),
        ((b"\x00\x00", 16, 0, 12), [(0, 12)]),
        ((b"\x00\xff", 16, 4, 8), [(0, 4), (1, 4)]),
        ((b"\xf0\xf0", 16, 0, 16), [(0, 4), (1, 4), (0, 4), (1, 4)]),
        ((b"\x0f\x0f", 16, 0, 16), [(1, 4), (0, 4), (1, 4), (0, 4)]),
        ((b"\x00", 8, 0, 6), [(0, 6)]),
        ((b"\x00", 8, 1, 6), [(0, 6)]),
        ((b"\xff", 4, 0, 8), [(1, 4)]),
        ((b"\xff", 4, 4, 8), []),
        ((b"\x06\x55", 16, 3, 13), [(0, 5), (1, 1), (0, 1), (1, 1), (0, 1), (1, 1), (0, 1), (1, 1), (0, 1)]),
        ((b"\x06\x55", 16, 5, 2), [(0, 2)]),
        ((b"\x0f\xff", 16, 2, 10), [(1, 2), (0, 4), (1, 4)]),
        (
            (b"\x55\xaa", 16, 1, 15),
            [
                (0, 1),
                (1, 1),
                (0, 1),
                (1, 1),
                (0, 1),
                (1, 1),
                (0, 2),
                (1, 1),
                (0, 1),
                (1, 1),
                (0, 1),
                (1, 1),
                (0, 1),
                (1, 1),
            ],
        ),
    ],
)
def test_bde_eow_bitmap_runs(test_input: tuple[bytes, int, int, int], expected: list[tuple[int, int]]) -> None:
    assert list(_iter_bitmap(*test_input)) == expected


@pytest.mark.parametrize(
    ("bitmap", "sector", "count", "expected"),
    [
        (b"\x01", 6, 4, [(3, 6, 2), (0, 8, 2)]),
        (b"\x01", 2, 3, [(3, 2, 3)]),
        (b"\x02", 6, 6, [(0, 6, 2), (3, 8, 4)]),
        (b"\x05", 6, 12, [(3, 6, 2), (0, 8, 8), (3, 16, 2)]),
    ],
)
def test_bde_eow_run_state_mid_chunk(
    bitmap: bytes, sector: int, count: int, expected: list[tuple[int, int, int]]
) -> None:
    eow_bitmap = SimpleNamespace(
        region_offset=0,
        runs=lambda chunk, length: _iter_bitmap(bitmap, 8, chunk, length),
    )
    stream = SimpleNamespace(
        is_eow=True,
        sector_size=512,
        _eow_sectors_per_chunk=8,
        _eow_bitmaps=[eow_bitmap],
        _eow_bitmap_lookup=[0],
    )

    assert list(BitlockerStream._iter_run_state(stream, sector, count)) == expected
