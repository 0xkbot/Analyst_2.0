import inspect
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Annotated

from pydantic import Field, create_model
from pydantic.json_schema import GenerateJsonSchema

from analyst.core.contract import Diagnostic

HEX_INTEGER_PATTERN = r"^0[xX][0-9a-fA-F]+$"
HexInt = Annotated[str, Field(pattern=HEX_INTEGER_PATTERN)]


@dataclass(frozen=True)
class ToolExecution:
    result: dict[str, object]  # 这次执行唯一的 Result：status、detail 与其它业务字段；不含 content
    content_windows: tuple[str, ...] = ()  # 载荷 content 的分窗，按顺序；没有正文载荷时为空
    diagnostics: tuple[Diagnostic, ...] = ()


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    parameters: dict[str, object]
    is_terminal: bool
    result_kind: str


class _ClosedObjectSchema(GenerateJsonSchema):
    # Nested models are closed by the tool protocol, not by each model's own extra= config.
    # pydantic 自动加的 title 键对模型没有信息量，只占每轮工具表的体量，一律不生成。
    def model_schema(self, schema):
        json_schema = super().model_schema(schema)
        json_schema["additionalProperties"] = False
        json_schema.pop("title", None)
        return json_schema

    def typed_dict_schema(self, schema):
        json_schema = super().typed_dict_schema(schema)
        json_schema.pop("title", None)
        return json_schema

    def field_title_should_be_set(self, schema) -> bool:
        return False


def _strip_nullable(schema: dict) -> None:
    """`T | None` 的唯一编译规则，顶层参数与嵌套对象的字段共用：pydantic 把它写成含 null 的 anyOf 并列入 required，
    这里只留 T 并移出 required；省略后的补值由 _fill_object 完成。"""
    for name, field in schema["properties"].items():
        if "anyOf" in field:
            field.update(next(member for member in field.pop("anyOf") if member != {"type": "null"}))
            schema["required"].remove(name)


def tool(description: str, is_terminal: bool, result_kind: str) -> Callable[[Callable[..., Awaitable[object]]], Tool]:
    def define_tool(function: Callable[..., Awaitable[object]]) -> Tool:
        # Every field is declared required so pydantic writes no default; the omission semantics of `T | None`
        # reach the required list only through _strip_nullable.
        input_model = create_model(function.__name__, **{parameter.name: (parameter.annotation, ...)
                                                         for parameter in inspect.signature(function).parameters.values()})
        parameters = input_model.model_json_schema(schema_generator=_ClosedObjectSchema)
        # pydantic 在没有必填字段时不写 required；工具输入协议总是带这个键，零参数工具也一样。
        parameters.setdefault("required", [])
        _strip_nullable(parameters)
        # 嵌套对象只在各自位置出现一次，直接内联；provider 与参数校验都不再需要 $defs / $ref。
        # Tool 参数里的嵌套对象只有一层：要么参数本身是对象，要么是对象数组；按这两个位置把 $ref 换成定义本体。
        definitions = parameters.pop("$defs", {})
        for name, schema in parameters["properties"].items():
            if "$ref" in schema:
                nested = parameters["properties"][name] = {**definitions[schema.pop("$ref").rsplit("/", 1)[1]], **schema}
            elif "items" in schema and "$ref" in schema["items"]:
                nested = schema["items"] = definitions[schema["items"]["$ref"].rsplit("/", 1)[1]]
            else:
                continue
            _strip_nullable(nested)
        return Tool(function.__name__, description, parameters, is_terminal, result_kind)

    return define_tool


_JSON_TYPES = {"string": str, "boolean": bool, "number": (int, float), "object": dict, "array": list}
_JSON_TYPE_NAMES = {bool: "boolean", int: "integer", float: "number", str: "string", list: "array", dict: "object"}


def _check_value(schema: dict, value: object, path: str, problems: list[str]) -> None:
    json_type = schema["type"]
    if value is None:
        problems.append(f"{path}: null is not accepted; expected {json_type}")
        return
    # bool 是 int 的子类：布尔值不当数值，整数不当布尔值。
    if not isinstance(value, _JSON_TYPES[json_type]) or isinstance(value, bool) != (json_type == "boolean"):
        problems.append(f"{path}: expected {json_type}, got {_JSON_TYPE_NAMES[type(value)]}")
        return
    if json_type == "array":
        for index, item in enumerate(value):
            _check_value(schema["items"], item, f"{path}[{index}]", problems)
    elif json_type == "object":
        _check_object(schema, value, path, problems)


def _check_object(schema: dict, value: dict, path: str, problems: list[str]) -> None:
    prefix = f"{path}." if path else ""
    properties = schema["properties"]
    problems.extend(f"missing required field {prefix}{name}" for name in schema["required"] if name not in value)
    unknown = [name for name in value if name not in properties]
    problems.extend(f"unknown field {prefix}{name}" for name in unknown)
    if unknown:
        problems.append(f"fields of {path or 'the arguments'}: {', '.join(properties)}")
    for name, item in value.items():
        if name in properties:
            _check_value(properties[name], item, prefix + name, problems)


def _fill_object(schema: dict, value: dict) -> dict:
    # 有的模型把每个可选字符串都填成 ""，空串对这些字段没有可区分的含义，与省略一样补成 None。
    filled = {}
    for name, field in schema["properties"].items():
        item = value.get(name)
        if item == "" and name not in schema["required"] and field["type"] == "string":
            item = None
        elif field["type"] == "object" and item is not None:
            item = _fill_object(field, item)
        elif field["type"] == "array" and field["items"]["type"] == "object" and item is not None:
            item = [_fill_object(field["items"], element) for element in item]
        filled[name] = item
    return filled


def check_tool_arguments(tool: Tool, raw_input: dict[str, object]) -> dict[str, object]:  # Result
    problems: list[str] = []
    _check_object(tool.parameters, raw_input, "", problems)
    if problems:
        return {"status": False, "detail": "; ".join(problems)}
    return {"status": True, "arguments": _fill_object(tool.parameters, raw_input)}
