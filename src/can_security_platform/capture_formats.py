import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Literal

from can.util import dlc2len

from can_security_platform.models import Frame

CaptureFormat = Literal["asc", "trc", "candump"]


@dataclass(frozen=True)
class DecodedFrame:
    frame: Frame
    channel: str
    raw_dlc: int | None = None


def _number(value: str) -> Decimal:
    if not re.fullmatch(r"\d+(?:\.\d+)?", value):
        raise ValueError(f"expected a non-negative decimal timestamp, got {value!r}")
    return Decimal(value)


def _uint(value: str, base: int = 10) -> int:
    pattern = r"[0-9A-Fa-f]+" if base == 16 else r"\d+"
    if not re.fullmatch(pattern, value):
        raise ValueError(f"invalid base-{base} unsigned integer: {value!r}")
    return int(value, base)


def _length(raw: int, fd: bool = False) -> int:
    if not 0 <= raw <= 15:
        raise ValueError(f"wire DLC must be in [0, 15], got {raw}")
    return dlc2len(raw) if fd else min(raw, 8)


def _payload(tokens: list[str], length: int, base: int = 16) -> str:
    if len(tokens) != length:
        raise ValueError(f"expected exactly {length} data bytes, got {len(tokens)}")
    return bytes(_uint(token, base) for token in tokens).hex()


def _direction(value: str) -> bool:
    if value not in ("Rx", "Tx"):
        raise ValueError(f"unsupported frame direction: {value!r}")
    return value == "Rx"


class TextCaptureDecoder:
    """Strict, documented text subsets; never silently discard unknown event records."""

    def __init__(self, format: CaptureFormat) -> None:
        self.format = format
        self._base: int | None = None
        self._relative = False
        self._elapsed = Decimal(0)
        self._trigger = False
        self._ended = False
        self._data_started = False
        self._version: str | None = None
        self._columns: list[str] | None = None
        self._start_time_seen = False

    @property
    def timestamp_basis(self) -> str:
        if self.format == "trc":
            return "TRC millisecond offsets converted to seconds; STARTTIME not added"
        if self.format == "asc":
            return (
                "ASC relative deltas accumulated in file order; date/timezone not added"
                if self._relative
                else "ASC numeric record seconds; trigger date/timezone not added"
            )
        return "candump numeric record seconds; no timezone conversion"

    def parse(self, line: str) -> DecodedFrame | None:
        text = line.strip()
        if not text:
            return None
        if self.format == "candump":
            return self._candump(text)
        if self.format == "trc":
            return self._trc(text)
        if self.format == "asc":
            return self._asc(text)
        raise ValueError(f"unsupported capture format: {self.format}")

    def finish(self) -> None:
        if self.format == "asc" and self._trigger and not self._ended:
            raise ValueError("ASC trigger block is missing End TriggerBlock")

    def _candump(self, text: str) -> DecodedFrame | None:
        if text.startswith("#"):
            return None
        match = re.fullmatch(
            r"\((\d+(?:\.\d+)?)\)\s+(\S{1,128})\s+"
            r"([0-9A-Fa-f]{3}|[0-9A-Fa-f]{8})#(\S*)(?:\s+([RT]))?",
            text,
        )
        if match is None:
            raise ValueError("expected candump -L: (seconds) channel ID#data [R|T]")
        stamp, channel, identifier, data, direction = match.groups()
        can_id = int(identifier, 16)
        if can_id & 0xC0000000:
            raise ValueError(
                "encoded EFF/RTR identifier flag bits are not supported in candump text"
            )
        error = bool(can_id & 0x20000000)
        fd = data.startswith("#")
        brs = esi = remote = False
        raw_dlc: int | None = None
        if fd:
            if error or len(data) < 2 or data[1] not in "0123":
                raise ValueError("unsupported candump FD/error flags")
            flags = int(data[1], 16)
            brs, esi = bool(flags & 1), bool(flags & 2)
            data = data[2:]
            length = len(data) // 2
        else:
            if "_" in data:
                data, suffix = data.split("_", 1)
                raw_dlc = _uint(suffix, 16)
                if raw_dlc not in range(9, 16):
                    raise ValueError("candump raw-DLC suffix must be 9..F")
            if data.startswith("R"):
                if error or not re.fullmatch(r"R[0-8]?", data):
                    raise ValueError("invalid candump remote frame")
                remote = True
                length = int(data[1:]) if data[1:] else 0
                data = ""
            else:
                length = len(data) // 2
            if raw_dlc is not None and length != 8:
                raise ValueError("raw DLC 9..F requires an eight-byte Classic frame")
        frame = Frame(
            timestamp=float(_number(stamp)),
            arbitration_id=can_id & 0x1FFFFFFF,
            is_extended_id=len(identifier) == 8 and not error,
            data=data,
            dlc=length,
            is_remote_frame=remote,
            is_error_frame=error,
            is_fd=fd,
            bitrate_switch=brs,
            error_state_indicator=esi,
            is_rx=direction != "T",
        )
        return DecodedFrame(frame, channel, raw_dlc)

    def _asc(self, text: str) -> DecodedFrame | None:
        lower = text.lower()
        if text.startswith("//"):
            return None
        if lower.startswith("date "):
            if self._data_started:
                raise ValueError("ASC date header after frame data is unsupported")
            return None
        if lower.startswith("base "):
            match = re.fullmatch(r"base (hex|dec)\s+timestamps (absolute|relative)", lower)
            if match is None or self._base is not None or self._data_started:
                raise ValueError("invalid, duplicate or late ASC base/timestamps header")
            self._base = 16 if match[1] == "hex" else 10
            self._relative = match[2] == "relative"
            return None
        if lower in ("internal events logged", "no internal events logged"):
            return None
        if lower.startswith("begin triggerblock "):
            if self._trigger or self._data_started or self._ended:
                raise ValueError("multiple or late ASC trigger blocks are unsupported")
            self._trigger = True
            return None
        if lower == "end triggerblock":
            if not self._trigger or self._ended:
                raise ValueError("unexpected or duplicate ASC End TriggerBlock")
            self._ended = True
            return None
        if self._ended or self._base is None:
            raise ValueError("ASC data requires a base header and an open measurement")
        fields = text.split()
        stamp = _number(fields[0])
        self._elapsed = self._elapsed + stamp if self._relative else stamp
        if fields[1:] == ["Start", "of", "measurement"]:
            return None
        self._data_started = True
        if len(fields) >= 2 and fields[1] == "CANFD":
            return self._asc_fd(fields, float(self._elapsed))
        if len(fields) < 3 or _uint(fields[1]) < 1:
            raise ValueError("invalid ASC record/channel")
        channel = str(int(fields[1]))
        if fields[2:] == ["ErrorFrame"]:
            return DecodedFrame(
                Frame(
                    timestamp=float(self._elapsed),
                    arbitration_id=0,
                    data="",
                    dlc=0,
                    is_error_frame=True,
                ),
                channel,
            )
        if len(fields) < 6:
            raise ValueError("incomplete ASC Classic frame")
        extended = fields[2].lower().endswith("x")
        can_id = _uint(fields[2][:-1] if extended else fields[2], self._base)
        raw = _uint(fields[5], self._base)
        length = _length(raw)
        if fields[4] not in ("d", "r"):
            raise ValueError("unsupported ASC frame type")
        remote = fields[4] == "r"
        data = _payload(fields[6:], 0 if remote else length, self._base)
        return DecodedFrame(
            Frame(
                timestamp=float(self._elapsed),
                arbitration_id=can_id,
                is_extended_id=extended,
                is_rx=_direction(fields[3]),
                is_remote_frame=remote,
                data=data,
                dlc=length,
            ),
            channel,
            raw,
        )

    def _asc_fd(self, fields: list[str], timestamp: float) -> DecodedFrame:
        if len(fields) < 17 or _uint(fields[2]) < 1:
            raise ValueError("incomplete ASC CANFD record")
        channel, direction, identifier = fields[2:5]
        rest = fields[5:]
        if rest[0] not in ("0", "1"):
            rest = rest[1:]
        if len(rest) < 12 or rest[0] not in ("0", "1") or rest[1] not in ("0", "1"):
            raise ValueError("unsupported ASC FD BRS/ESI layout")
        raw = _uint(rest[2], self._base or 16)
        length = _uint(rest[3])
        if _length(raw, True) != length or len(rest) != 4 + length + 8:
            raise ValueError("ASC FD DLC, length, payload or trailer mismatch")
        trailer = rest[4 + length :]
        for index, value in enumerate(trailer):
            _uint(value, 16 if index >= 2 else 10)
        flags = _uint(trailer[2], 16)
        if flags & ~0x7000:
            raise ValueError("unsupported ASC FD flag bits")
        if (
            not flags & 0x1000
            or bool(flags & 0x2000) != (rest[0] == "1")
            or (bool(flags & 0x4000) != (rest[1] == "1"))
        ):
            raise ValueError("ASC FD flags disagree with BRS/ESI or omit the FD flag")
        extended = identifier.lower().endswith("x")
        return DecodedFrame(
            Frame(
                timestamp=timestamp,
                arbitration_id=_uint(identifier[:-1] if extended else identifier, self._base or 16),
                is_extended_id=extended,
                is_rx=_direction(direction),
                is_fd=True,
                bitrate_switch=rest[0] == "1",
                error_state_indicator=rest[1] == "1",
                data=_payload(rest[4 : 4 + length], length, self._base or 16),
                dlc=length,
            ),
            str(int(channel)),
            raw,
        )

    def _trc(self, text: str) -> DecodedFrame | None:
        if text.startswith(";$"):
            if self._data_started:
                raise ValueError("TRC directives after frame data are unsupported")
            key, separator, value = text.partition("=")
            if not separator:
                raise ValueError("malformed TRC header directive")
            if key == ";$FILEVERSION":
                if self._version is not None or value not in ("1.1", "1.3", "2.0", "2.1"):
                    raise ValueError("duplicate or unsupported TRC version (use 1.1/1.3/2.0/2.1)")
                self._version = value
            elif key == ";$STARTTIME":
                if self._start_time_seen:
                    raise ValueError("duplicate TRC STARTTIME")
                _number(value)
                self._start_time_seen = True
            elif key == ";$COLUMNS":
                columns = value.split(",")
                required = {"N", "O", "T", "I", "d", "D"}
                if (
                    self._columns is not None
                    or len(set(columns)) != len(columns)
                    or not required.issubset(columns)
                    or columns[-1] != "D"
                    or set(columns) - (required | {"B", "R", "L", "l"})
                    or ("L" in columns) == ("l" in columns)
                ):
                    raise ValueError("unsupported or duplicate TRC column layout")
                self._columns = columns
            else:
                raise ValueError(f"unsupported TRC directive: {key}")
            return None
        if text.startswith(";"):
            return None
        if self._version is None or not self._start_time_seen:
            raise ValueError("TRC requires FILEVERSION and STARTTIME before data")
        self._data_started = True
        if self._version.startswith("2."):
            if self._columns is None:
                raise ValueError("TRC 2.x requires COLUMNS")
            tokens = text.split(maxsplit=len(self._columns) - 1)
            if len(tokens) == len(self._columns) - 1:
                tokens.append("")
            if len(tokens) != len(self._columns):
                raise ValueError("incomplete TRC row")
            row = dict(zip(self._columns, tokens, strict=True))
            kind = row["T"]
            if kind not in ("DT", "RR", "FD", "FB", "FE", "BI"):
                raise ValueError(f"unsupported TRC record type: {kind}")
            fd, remote = kind in ("FD", "FB", "FE", "BI"), kind == "RR"
            raw = _uint(row["L"]) if "L" in row else None
            length = _length(raw, fd) if raw is not None else _uint(row["l"])
            channel = str(_uint(row.get("B", "1")))
            number, offset, identifier, direction, data = (
                row["N"],
                row["O"],
                row["I"],
                row["d"],
                row["D"].split(),
            )
        else:
            tokens = text.split()
            header_length = 5 if self._version == "1.1" else 7
            if len(tokens) < header_length:
                raise ValueError("incomplete TRC 1.x row")
            if self._version == "1.1":
                number, offset, direction, identifier, dlc = tokens[:5]
                channel = "1"
            else:
                number, offset, channel, direction, identifier, _, dlc = tokens[:7]
                channel = str(_uint(channel))
            raw = _uint(dlc)
            length, fd, kind = _length(raw), False, "DT"
            data = tokens[header_length:]
            remote = data == ["RTR"]
        _uint(number.removesuffix(")"))
        if int(channel) < 1:
            raise ValueError("TRC bus number must be positive")
        if not re.fullmatch(r"[0-9A-Fa-f]{1,8}", identifier):
            raise ValueError("TRC identifier must contain 1..8 hex digits")
        if remote and data == ["RTR"]:
            data = []
        return DecodedFrame(
            Frame(
                timestamp=float(_number(offset) / 1000),
                arbitration_id=int(identifier, 16),
                is_extended_id=len(identifier) > 4,
                is_rx=_direction(direction),
                is_fd=fd,
                is_remote_frame=remote,
                bitrate_switch=kind in ("FB", "BI"),
                error_state_indicator=kind in ("FE", "BI"),
                dlc=length,
                data=_payload(data, 0 if remote else length),
            ),
            channel,
            raw,
        )
