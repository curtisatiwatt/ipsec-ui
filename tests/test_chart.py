import pytest

from ipsecui.web.app import size
from ipsecui.web.chart import hourly, nice_top

MB = 1024 ** 2


@pytest.mark.parametrize("value, top", [(0, MB), (1, 1), (3, 5), (900 * MB, 1024 * MB), (1.3 * MB, 2 * MB), (240 * MB, 250 * MB), (26 * MB, 50 * MB)])
def test_axis_ends_at_a_round_number(value, top):
    assert nice_top(value) == pytest.approx(top) and nice_top(value) >= value


def test_hours():
    now = 1_800_000_000
    hour = now // 3600 * 3600
    data = hourly([[hour, 10, 20], [hour + 300, 1, 2], [hour - 3600, 5, 5], [hour - 48 * 3600, 999, 999]], now)
    assert len(data["columns"]) == 24
    assert (data["columns"][-1]["rx"], data["columns"][-1]["tx"]) == (11, 22)
    assert (data["rx"], data["tx"]) == (16, 27)
    assert all(c["rx_percent"] + c["tx_percent"] <= 100.01 for c in data["columns"])


def test_sizes():
    assert [size(n) for n in (0, 999, 1536, 250 * MB, 3.21 * 1024 * MB)] == ["0 B", "999 B", "1.5 KB", "250 MB", "3.2 GB"]
