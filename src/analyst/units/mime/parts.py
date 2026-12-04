"""MIME 函数 worker 入口：基础解析与部件解码共用同一份部件树与编号。"""
import email
from email.message import EmailMessage
from email.policy import default
from pathlib import Path

from oletools.olevba import is_mso_file, mso_file_extract

from analyst.core.contract import TOOL_STATUS_FAILED, TOOL_STATUS_LIMITED, TOOL_STATUS_OK

_LEADING_WHITESPACE = b"\r\n\t "
_BODY_SUFFIXES = {"text/html": ".html", "text/plain": ".txt"}
_NATURAL_NAME_MAX_BYTES = 200


def _parse_message(data: bytes) -> EmailMessage:
    # 与 classify 的结构签名一致：Word 容许头部段前的空白。
    return email.message_from_bytes(data.lstrip(_LEADING_WHITESPACE), policy=default)


def _list_leaf_parts(message: EmailMessage, part_number: str) -> list[tuple[str, EmailMessage]]:
    """叶部件及其 IMAP 式编号（1、2.1…）；单部件消息的正文编号为 1。"""
    if not message.is_multipart():
        return [(part_number or "1", message)]
    parts = []
    for index, child in enumerate(message.get_payload(), 1):
        parts += _list_leaf_parts(child, f"{part_number}.{index}" if part_number else str(index))
    return parts


def _read_declared_name(part: EmailMessage) -> str | None:
    # 邮件附件声明文件名；MHTML 部件只有 Content-Location，同样是样本给出的原始身份。
    for value in (part.get_filename(), part["Content-Location"]):
        if value is not None:
            return str(value)
    return None


def _build_file_name(part_number: str, name: str | None, suffix: str) -> str:
    base_name = (name or "").replace("\\", "/").split("?", 1)[0].rsplit("/", 1)[-1]
    if (base_name in ("", ".", "..") or any(ord(character) < 0x20 for character in base_name)
            or len(base_name.encode("utf-8")) > _NATURAL_NAME_MAX_BYTES):
        return f"part-{part_number}{suffix}"
    return f"part-{part_number}-{base_name}"


def parse_mime_infos(content_path: str) -> dict[str, object]:  # Result
    data = Path(content_path).read_bytes()
    try:
        message = _parse_message(data)
    except Exception as error:
        # email 解析器对畸形结构抛出的异常种类不定，都是未取得部件目录的已知结局。
        return {"status": TOOL_STATUS_FAILED, "detail": f"{type(error).__name__}: {error}"}
    headers = [{"name": name, "value": str(value)} for name, value in message.items()]
    mime_parts = []
    gaps = [f"top-level: {type(defect).__name__}" for defect in message.defects]
    for part_number, part in _list_leaf_parts(message, ""):
        record = {"part_number": part_number, "content_type": part.get_content_type()}
        try:
            record["size"] = len(part.get_payload(decode=True))
        except Exception:
            # 传输编码解码失败只丢这一部件的大小。
            gaps.append(f"part {part_number}: transfer encoding could not be decoded; size not obtained")
        for key, value in (("content_location", part["Content-Location"]), ("content_id", part["Content-ID"])):
            if value is not None:
                record[key] = str(value)
        gaps += [f"part {part_number}: {type(defect).__name__}" for defect in part.defects]
        mime_parts.append(record)
    infos = {"headers": headers, "mime_parts": mime_parts}
    return {"status": TOOL_STATUS_LIMITED if gaps else TOOL_STATUS_OK, "infos": {**infos, "parse_observations": gaps}}


def decode_mime_parts(content_path: str, output_dir: str) -> dict[str, object]:  # Result
    """把需要登记的部件写进 output_dir；返回 {status, parts:[{part_number, action?, file_name?, is_body?, detail?}]}。"""
    data = Path(content_path).read_bytes()
    try:
        message = _parse_message(data)
    except Exception as error:
        # 同基础解析：解析库失败种类不定。
        return {"status": TOOL_STATUS_FAILED, "detail": f"{type(error).__name__}: {error}"}
    decoded = []
    for part_number, part in _list_leaf_parts(message, ""):
        content_type = part.get_content_type()
        name = _read_declared_name(part)
        if content_type in _BODY_SUFFIXES and part.get_filename() is None:
            row = {"part_number": part_number, "is_body": True, "action": "body decoded with its declared charset"}
            try:
                # policy.default 按 charset 解码；未知字符集回退 UTF-8，坏字节用替换字符。
                text = part.get_content()
            except Exception:
                row["detail"] = "body could not be decoded with its declared charset; not registered as a separate file"
                decoded.append(row)
                continue
            content = text.encode("utf-8")
        elif part.get_content_maintype() == "text" and part.get_filename() is None:
            decoded.append({"part_number": part_number, "detail": "text resource; not registered as a separate file"})
            continue
        else:
            row = {"part_number": part_number, "is_body": False,
                   "action": "transfer encoding decoded"}
            try:
                content = part.get_payload(decode=True)
            except Exception:
                row["detail"] = "transfer encoding could not be decoded; not registered as a separate file"
                decoded.append(row)
                continue
            if is_mso_file(content):
                row["action"] = "transfer encoding decoded, ActiveMime data decompressed"
                try:
                    content = mso_file_extract(content)
                except Exception:
                    # oletools 对畸形 ActiveMime 抛出的异常种类不定，都是该部件未能解压的已知结局。
                    row["detail"] = "ActiveMime data could not be decompressed; embedded object not recovered"
                    decoded.append(row)
                    continue
        if not content:
            row["detail"] = "empty after decoding; not registered as a separate file"
            decoded.append(row)
            continue
        file_name = _build_file_name(part_number, name, _BODY_SUFFIXES.get(content_type, ".bin"))
        (Path(output_dir) / file_name).write_bytes(content)
        row["file_name"] = file_name
        decoded.append(row)
    return {"status": TOOL_STATUS_OK, "parts": decoded}
