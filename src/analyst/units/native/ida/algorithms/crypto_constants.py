"""已知密码常量表的字节扫描：整表精确匹配与稀疏初值序列匹配，位置是输入字节内的偏移。"""
import struct

from analyst.units.native.ida.algorithms.crypto_tables import CRYPTO_SPARSE_TABLES, CRYPTO_TABLES

_BYTE_ORDER_LITTLE = "little"
_BYTE_ORDER_BIG = "big"
# 每张表每次扫描的命中上限：把同一张表铺满整段就能让命中无界膨胀，超出部分不交付。
_MAX_HITS_PER_TABLE = 64
# 稀疏表的后续常量须在前一常量之后 64 字节内出现。
_SPARSE_WINDOW_BYTES = 64
_FORMATS = {1: "B", 4: "I", 8: "Q"}
_BYTE_ORDERS = ((_BYTE_ORDER_LITTLE, "<"), (_BYTE_ORDER_BIG, ">"))


# 每项 {hit: 命中的 {algorithm, name[, byte_order]}, pattern: 整表字节}；单字节表与字节序无关，byte_order 缺席。
_patterns: list[dict] = []
for _algorithm, _name, _element_size, _values in CRYPTO_TABLES:
    _layout = f"{len(_values)}{_FORMATS[_element_size]}"
    if _element_size == 1:
        _patterns.append({"hit": {"algorithm": _algorithm, "name": _name}, "pattern": struct.pack(_layout, *_values)})
    elif max(_values) < 0x100:
        # 元素全是单字节值时两种字节序的模式只差一个错位，大端只会给同一处命中再报一次。
        _patterns.append({"hit": {"algorithm": _algorithm, "name": _name, "byte_order": _BYTE_ORDER_LITTLE},
                          "pattern": struct.pack("<" + _layout, *_values)})
    else:
        _patterns.extend({"hit": {"algorithm": _algorithm, "name": _name, "byte_order": byte_order},
                          "pattern": struct.pack(prefix + _layout, *_values)} for byte_order, prefix in _BYTE_ORDERS)
_PATTERNS = tuple(_patterns)
# 每项 {hit, words: 依次出现的 32 位初值字节}。
_SPARSE_PATTERNS = tuple({"hit": {"algorithm": algorithm, "name": name, "byte_order": byte_order},
                          "words": tuple(struct.pack(prefix + "I", value) for value in values)}
                         for algorithm, name, values in CRYPTO_SPARSE_TABLES for byte_order, prefix in _BYTE_ORDERS)


def _match_sparse_tail(data: bytes, position: int, words: tuple[bytes, ...]) -> bool:
    for word in words:
        found = data.find(word, position, position + _SPARSE_WINDOW_BYTES + len(word) - 1)
        if found == -1:
            return False
        position = found + len(word)
    return True


def scan_crypto_constants(data: bytes) -> dict:
    """{hits: 按偏移排序的 {offset, algorithm, name[, byte_order]}, omitted: 达到命中上限的表的说明}。"""
    hits = []
    omitted = []
    for table in _PATTERNS:
        count = 0
        position = data.find(table["pattern"])
        while position != -1:
            if count == _MAX_HITS_PER_TABLE:
                omitted.append(f"{table['hit']['name']} has more than {_MAX_HITS_PER_TABLE} hits; the rest are not listed")
                break
            hits.append({"offset": position, **table["hit"]})
            count += 1
            position = data.find(table["pattern"], position + 1)
    for table in _SPARSE_PATTERNS:
        words = table["words"]
        count = 0
        position = data.find(words[0])
        while position != -1:
            if _match_sparse_tail(data, position + len(words[0]), words[1:]):
                if count == _MAX_HITS_PER_TABLE:
                    omitted.append(f"{table['hit']['name']} has more than {_MAX_HITS_PER_TABLE} hits; the rest are not listed")
                    break
                hits.append({"offset": position, **table["hit"]})
                count += 1
            position = data.find(words[0], position + 1)
    hits.sort(key=lambda hit: hit["offset"])
    return {"hits": hits, "omitted": omitted}
