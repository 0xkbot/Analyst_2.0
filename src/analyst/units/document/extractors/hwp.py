import io
import zlib
from pathlib import Path

import olefile
from oletools import oleobj

from analyst.units.document.extractors.ole import (
    build_natural_name,
    collect_outcomes,
    publish_exchange_file,
    read_compound_entry,
    run_extractor,
    scan_surface,
)

# Hancom HWP 5.0：BIN_DATA 的类型与压缩已由基础解析读出；本抽取器只按 bin_data 声明的目录项恢复对象。
_BIN_DATA_EMBEDDING = 1
_BIN_DATA_STORAGE = 2
_OLE_EXTENSION = "ole"
_OLE_NATIVE_STREAM_NAME = "\x01Ole10Native"


def _collect_hwp(content_path: str, exchange_dir: Path, declarations: dict, output: dict) -> dict:  # {}
    with olefile.OleFileIO(content_path) as ole_file:
        def recover_bin_data(index: int, item: dict) -> dict:
            if item["type"] == _BIN_DATA_STORAGE:
                return {"detail": "STORAGE BinData is not recovered"}
            if item["type"] != _BIN_DATA_EMBEDDING:
                return {"detail": "Linked BinData; the object is outside the document"}
            if "directory_id" not in item:
                return {"detail": "BinData target stream not uniquely resolved by basic parsing; object not recovered"}
            content = read_compound_entry(ole_file, item["directory_id"])
            try:
                content = zlib.decompress(content, -zlib.MAX_WBITS) if item["compressed"] else content
            except zlib.error:
                return {"detail": "BinData stream failed to decompress as declared; object bytes not obtained"}
            name = None
            # .OLE BinData 是 4 字节长度前缀加 CFB；CFB 根上的 Ole10Native 才包装着原文件。
            if item["extension"].casefold() == _OLE_EXTENSION and content[4:4 + len(olefile.MAGIC)] == olefile.MAGIC:
                content = content[4:]
                with olefile.OleFileIO(io.BytesIO(content)) as object_file:
                    if object_file.exists(_OLE_NATIVE_STREAM_NAME):
                        native = oleobj.OleNativeStream(object_file.openstream(_OLE_NATIVE_STREAM_NAME).read())
                        if native.data is not None:
                            content, name = native.data, native.filename
            stem = f"BIN{item['bin_data_id']:04X}"
            natural_name = build_natural_name(name) if name else None
            relative_path = (f"{stem}-{natural_name}" if natural_name
                             else build_natural_name(f"{stem}.{item['extension']}") or f"{stem}.bin")
            recovered = {"relative_path": publish_exchange_file(exchange_dir, relative_path, content)}
            if name:
                recovered["name"] = name
            return recovered

        collect_outcomes(output, "bin_data", declarations.get("bin_data", []), recover_bin_data,
                         "BinData object could not be recovered; object bytes not obtained")
    return {}


def build_output(content_path: str, exchange_dir: Path, declarations: dict) -> dict:
    output = {"code_units": [], "observations": []}
    scan_surface(output, "HWP compound file could not be opened; embedded objects not obtained",
                 lambda: _collect_hwp(content_path, exchange_dir, declarations, output))
    return output


if __name__ == "__main__":
    run_extractor(build_output)
