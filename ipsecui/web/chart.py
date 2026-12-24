"""Numbers for the traffic chart: 24 columns, one per hour, received and sent stacked."""
import math

HOURS = 24
_STEPS = (1, 2, 2.5, 5, 10)


def nice_top(value):
    """The end of the axis: a round number in the unit people read it in."""
    if value <= 0:
        return 1024 ** 2
    unit = 1024 ** int(math.log(value, 1024)) if value >= 1 else 1
    value /= unit
    if value > 500:                 # 1000 MB reads worse than 1 GB
        return 1024 * unit
    scale = 10 ** math.floor(math.log10(value))
    return next(step * scale for step in _STEPS if step * scale >= value) * unit


def hourly(samples, now):
    """samples: [[start, received, sent], ...] -> {"top", "columns": [{"start", "rx", "tx", ...}]}"""
    current = int(now) // 3600
    columns = [{"start": hour * 3600, "rx": 0, "tx": 0} for hour in range(current - HOURS + 1, current + 1)]
    for start, rx, tx in samples:
        index = int(start) // 3600 - (current - HOURS + 1)
        if 0 <= index < HOURS:
            columns[index]["rx"] += rx
            columns[index]["tx"] += tx
    top = nice_top(max(c["rx"] + c["tx"] for c in columns))
    for column in columns:
        column["rx_percent"] = round(100 * column["rx"] / top, 2)
        column["tx_percent"] = round(100 * column["tx"] / top, 2)
    return {"top": top, "columns": columns, "rx": sum(c["rx"] for c in columns), "tx": sum(c["tx"] for c in columns)}
