"""Static projection of calls to documented Inno action APIs in IFPS bytecode, with argument expressions recovered
by a bounded backward data-flow walk instead of emulation."""
from dataclasses import dataclass

from .ifps import (
    AOp,
    Function,
    Instruction,
    Op,
    Operand,
    OperandType,
    VariableSpec,
    VariableType,
)


@dataclass(frozen=True)
class IFPSAction:
    action_kind: str  # execute / registry / download / file / icon
    statement: str
    native_flags: tuple[str, ...]


@dataclass(frozen=True)
class _ActionSignature:
    action_kind: str
    show_arg: int | None = None
    wait_arg: int | None = None
    native_flags: tuple[str, ...] = ()
    registry_target: bool = False


@dataclass(frozen=True)
class _Expression:
    text: str
    value: object = None
    resolved: bool = False


_EXEC_SIGNATURE = _ActionSignature(
    "execute",
    show_arg=3,
    wait_arg=4,
)
_SHELL_EXEC_SIGNATURE = _ActionSignature(
    "execute",
    show_arg=4,
    wait_arg=5,
    native_flags=("shellexec",),
)
_REGISTRY_SIGNATURE = _ActionSignature("registry", registry_target=True)

_ACTION_SIGNATURES = {
    "Exec": _EXEC_SIGNATURE,
    "ExecAsOriginalUser": _ActionSignature(
        "execute",
        show_arg=3,
        wait_arg=4,
        native_flags=("originaluser",),
    ),
    "ExecWithNativeSysDir": _ActionSignature(
        "execute",
        show_arg=3,
        wait_arg=4,
        native_flags=("nativesysdir",),
    ),
    "ExecAndCaptureOutput": _ActionSignature(
        "execute",
        show_arg=3,
        wait_arg=4,
        native_flags=("captureoutput",),
    ),
    "ExecAndLogOutput": _ActionSignature(
        "execute",
        show_arg=3,
        wait_arg=4,
        native_flags=("logoutput",),
    ),
    "ExecAndCaptureOutputWithNativeSysDir": _ActionSignature(
        "execute",
        show_arg=3,
        wait_arg=4,
        native_flags=("captureoutput", "nativesysdir"),
    ),
    "ExecAndLogOutputWithNativeSysDir": _ActionSignature(
        "execute",
        show_arg=3,
        wait_arg=4,
        native_flags=("logoutput", "nativesysdir"),
    ),
    "ShellExec": _SHELL_EXEC_SIGNATURE,
    "ShellExecAsOriginalUser": _ActionSignature(
        "execute",
        show_arg=4,
        wait_arg=5,
        native_flags=("shellexec", "originaluser"),
    ),
    "DownloadTemporaryFile": _ActionSignature(
        "download",
        native_flags=("download",),
    ),
    "DownloadTemporaryFileWithISSigVerify": _ActionSignature(
        "download",
        native_flags=("download", "issigverify"),
    ),
    "CopyFile": _ActionSignature("file"),
    "RenameFile": _ActionSignature("file"),
    "RestartReplace": _ActionSignature(
        "file",
        native_flags=("restartreplace",),
    ),
    "DeleteFile": _ActionSignature("file", native_flags=("delete",)),
    "DelayDeleteFile": _ActionSignature(
        "file",
        native_flags=("delete", "delayed"),
    ),
    "CreateDir": _ActionSignature("file", native_flags=("createdir",)),
    "ForceDirectories": _ActionSignature("file", native_flags=("createdir",)),
    "RemoveDir": _ActionSignature("file", native_flags=("removedir",)),
    "DelTree": _ActionSignature("file", native_flags=("deletetree",)),
    "SaveStringToFile": _ActionSignature("file", native_flags=("write",)),
    "SaveStringsToFile": _ActionSignature("file", native_flags=("write",)),
    "SaveStringsToUTF8File": _ActionSignature("file", native_flags=("write",)),
    "SaveStringsToUTF8FileWithoutBOM": _ActionSignature(
        "file",
        native_flags=("write",),
    ),
    "ExtractTemporaryFile": _ActionSignature(
        "file",
        native_flags=("extracttemporary",),
    ),
    "ExtractTemporaryFiles": _ActionSignature(
        "file",
        native_flags=("extracttemporary",),
    ),
    "Extract7ZipArchive": _ActionSignature(
        "file",
        native_flags=("extractarchive",),
    ),
    "ExtractArchive": _ActionSignature(
        "file",
        native_flags=("extractarchive",),
    ),
    "CreateShellLink": _ActionSignature(
        "icon",
    ),
    "UnpinShellLink": _ActionSignature("icon", native_flags=("unpin",)),
    "RegisterServer": _ActionSignature(
        "execute",
        native_flags=("registerserver",),
    ),
    "RegisterTypeLibrary": _ActionSignature(
        "execute",
        native_flags=("registertypelib",),
    ),
    "UnregisterServer": _ActionSignature(
        "execute",
        native_flags=("unregisterserver",),
    ),
    "UnregisterTypeLibrary": _ActionSignature(
        "execute",
        native_flags=("unregistertypelib",),
    ),
    "LoadDLL": _ActionSignature(
        "execute",
        native_flags=("loadlibrary",),
    ),
    "RegWriteStringValue": _REGISTRY_SIGNATURE,
    "RegWriteExpandStringValue": _REGISTRY_SIGNATURE,
    "RegWriteMultiStringValue": _REGISTRY_SIGNATURE,
    "RegWriteDWordValue": _REGISTRY_SIGNATURE,
    "RegWriteBinaryValue": _REGISTRY_SIGNATURE,
    "RegDeleteKeyIncludingSubkeys": _REGISTRY_SIGNATURE,
    "RegDeleteKeyIfEmpty": _REGISTRY_SIGNATURE,
    "RegDeleteValue": _REGISTRY_SIGNATURE,
    "SetIniBool": _ActionSignature(
        "file",
        native_flags=("iniwrite",),
    ),
    "SetIniInt": _ActionSignature(
        "file",
        native_flags=("iniwrite",),
    ),
    "SetIniString": _ActionSignature(
        "file",
        native_flags=("iniwrite",),
    ),
    "DeleteIniSection": _ActionSignature(
        "file",
        native_flags=("inidelete",),
    ),
    "DeleteIniEntry": _ActionSignature(
        "file",
        native_flags=("inidelete",),
    ),
}

_QUALIFIED_ACTION_SIGNATURES = {
    ("tdownloadwizardpage", "add"): _ActionSignature(
        "download",
        native_flags=("download", "downloadpage"),
    ),
    ("tdownloadwizardpage", "addex"): _ActionSignature(
        "download",
        native_flags=("download", "downloadpage", "credentials"),
    ),
    ("tdownloadwizardpage", "addwithissigverify"): _ActionSignature(
        "download",
        native_flags=("download", "downloadpage", "issigverify"),
    ),
    ("tdownloadwizardpage", "addexwithissigverify"): _ActionSignature(
        "download",
        native_flags=(
            "download",
            "downloadpage",
            "issigverify",
            "credentials",
        ),
    ),
    ("textractionwizardpage", "add"): _ActionSignature(
        "file",
        native_flags=("extractarchive", "extractionpage"),
    ),
    ("textractionwizardpage", "addex"): _ActionSignature(
        "file",
        native_flags=("extractarchive", "extractionpage", "password"),
    ),
}

_SHOW_FLAGS = {
    0: "runhidden",
    2: "runminimized",
    3: "runmaximized",
    6: "runminimized",
    7: "runminimized",
    11: "runminimized",
}
_WAIT_FLAGS = {
    0: "nowait",
    1: "waituntilterminated",
    2: "waituntilidle",
}
_RAW_COMMANDLINE_EXEC_FUNCTIONS = {
    "Exec",
    "ExecAsOriginalUser",
    "ExecWithNativeSysDir",
    "ExecAndCaptureOutput",
    "ExecAndLogOutput",
    "ExecAndCaptureOutputWithNativeSysDir",
    "ExecAndLogOutputWithNativeSysDir",
}
_MAX_DATAFLOW_WINDOW = 4096


def _literal(value: object) -> _Expression:
    # Raw bytes and isolated UTF-16 units may be shown but cannot become resolved targets.
    resolved = not isinstance(value, bytes) and not (
        isinstance(value, str) and any(0xD800 <= ord(character) <= 0xDFFF for character in value))
    return _Expression(repr(value), value, resolved)


def _operand_expression(
    body: list[Instruction],
    before: int,
    operand: Operand,
    seen: frozenset[tuple[int, VariableSpec]],
) -> _Expression:
    if operand.type is OperandType.Value and operand.value is not None:
        return _literal(operand.value.value)
    if operand.type is not OperandType.Variable or operand.variable is None:
        return _Expression(str(operand))
    return _variable_expression(body, before, operand.variable, seen)


def _same_variable(operand: object, variable: VariableSpec) -> bool:
    return isinstance(operand, Operand) and operand.type is OperandType.Variable and operand.variable == variable


def _stack_producer(
    body: list[Instruction],
    before: int,
    depth: int,
) -> tuple[int, Instruction] | None:
    lower_bound = max(0, before - _MAX_DATAFLOW_WINDOW)
    for index in range(before - 1, lower_bound - 1, -1):
        instruction = body[index]
        if instruction.opcode not in (Op.Push, Op.PushVar, Op.PushType):
            continue
        if instruction.stack is not None and instruction.stack + 1 == depth:
            return index, instruction
    return None


def _call_arguments(
    body: list[Instruction],
    call_index: int,
    callee: Function,
    seen: frozenset[tuple[int, VariableSpec]],
) -> tuple[_Expression, ...]:
    instruction = body[call_index]
    if instruction.stack is None or callee.decl is None:
        return tuple(
            _Expression(parameter.name or f"Argument{index + 1}")
            for index, parameter in enumerate(callee.decl.parameters if callee.decl else ())
        )
    result_slots = 0 if callee.decl.void else 1
    expressions: list[_Expression] = []
    for argument_index in range(callee.decl.argc):
        depth = instruction.stack - result_slots - argument_index
        producer = _stack_producer(body, call_index, depth)
        if producer is None:
            expressions.append(_Expression(f"Argument{argument_index + 1}"))
            continue
        producer_index, producer_instruction = producer
        if producer_instruction.opcode is Op.PushType:
            variable = VariableSpec(depth, VariableType.Local)
            expressions.append(_variable_expression(body, call_index, variable, seen))
            continue
        operand = producer_instruction.operands[0]
        if isinstance(operand, Operand):
            expressions.append(_operand_expression(body, producer_index, operand, seen))
        else:
            expressions.append(_Expression(str(operand)))
    return tuple(expressions)


def _variable_expression(
    body: list[Instruction],
    before: int,
    variable: VariableSpec,
    seen: frozenset[tuple[int, VariableSpec]],
) -> _Expression:
    # `seen` spans nested call arguments too, which bounds the recursion depth for any bytecode.
    marker = (before, variable)
    if marker in seen or len(seen) >= 32:
        return _Expression(str(variable))
    seen = seen | {marker}

    lower_bound = max(0, before - _MAX_DATAFLOW_WINDOW)
    for index in range(before - 1, lower_bound - 1, -1):
        instruction = body[index]
        if instruction.opcode is Op.Assign and _same_variable(instruction.operands[0], variable):
            source = instruction.operands[1]
            if isinstance(source, Operand):
                return _operand_expression(body, index, source, seen)
            return _Expression(str(source))

        if instruction.opcode is Op.Calculate and _same_variable(instruction.operands[0], variable):
            left = _variable_expression(body, index, variable, seen)
            source = instruction.operands[1]
            right = (
                _operand_expression(body, index, source, seen)
                if isinstance(source, Operand)
                else _Expression(str(source))
            )
            text = f"({left.text} {instruction.operator} {right.text})"
            if (
                instruction.operator is AOp.Add
                and left.resolved
                and right.resolved
                and isinstance(left.value, str)
                and isinstance(right.value, str)
            ):
                return _literal(left.value + right.value)
            return _Expression(text)

        if instruction.opcode is not Op.Call:
            continue
        callee = instruction.operands[0]
        if not isinstance(callee, Function) or callee.decl is None or callee.decl.void:
            continue
        result = _stack_producer(body, index, instruction.stack or -1)
        if result is None or result[1].opcode is not Op.PushVar:
            continue
        result_operand = result[1].operands[0]
        if not _same_variable(result_operand, variable):
            continue
        arguments = _call_arguments(body, index, callee, seen)
        if callee.name in {"ExpandConstant", "ExpandConstantEx"} and arguments:
            return arguments[0]
        if callee.name == "AddBackslash" and arguments and arguments[0].resolved and isinstance(arguments[0].value, str):
            value = arguments[0].value
            return _literal(value if value.endswith("\\") else value + "\\")
        rendered = ", ".join(argument.text for argument in arguments)
        return _Expression(f"{callee.name}({rendered})")

    return _Expression(str(variable))


def _expression_at(
    expressions: tuple[_Expression, ...],
    index: int | None,
) -> _Expression:
    if index is None or index >= len(expressions):
        return _Expression("")
    return expressions[index]


def _registry_view_flags(expression: _Expression) -> tuple[str, ...]:
    if not expression.resolved or not isinstance(expression.value, int):
        return ()
    flags: list[str] = []
    if expression.value & 0x01000000:
        flags.append("64bit")
    if expression.value & 0x02000000:
        flags.append("32bit")
    return tuple(flags)


def _project_action(
    parent: Function,
    instruction: Instruction,
    callee: Function,
    expressions: tuple[_Expression, ...],
    signature: _ActionSignature,
) -> IFPSAction:
    flags = list(signature.native_flags)
    if signature.registry_target:
        flags.extend(_registry_view_flags(_expression_at(expressions, 0)))
    elif callee.name in _RAW_COMMANDLINE_EXEC_FUNCTIONS:
        target_value = _expression_at(expressions, 0)
        # Inno documents Filename='>' as a special Exec form whose Params value is the complete CreateProcess
        # command line, so that command line is the actual target.
        if target_value.resolved and target_value.value == ">":
            flags.append("rawcommandline")

    show = _expression_at(expressions, signature.show_arg)
    if show.resolved and isinstance(show.value, int):
        flag = _SHOW_FLAGS.get(show.value)
        if flag and flag not in flags:
            flags.append(flag)
    wait = _expression_at(expressions, signature.wait_arg)
    if wait.resolved and isinstance(wait.value, int):
        flag = _WAIT_FLAGS.get(wait.value)
        if flag and flag not in flags:
            flags.append(flag)

    argument_text = ", ".join(expression.text for expression in expressions)
    return IFPSAction(
        action_kind=signature.action_kind,
        statement=f"{parent.name}@0x{instruction.offset:X}: {callee.name}({argument_text})",
        native_flags=tuple(flags),
    )


def _embedded_dll_module(callee: Function) -> str:
    module = callee.decl.module if callee.decl is not None else None
    if not module:
        return ""
    prefix, separator, target = module.casefold().partition("files:")
    if not separator:
        return ""
    return module[len(prefix) + len(separator) :] or module


def _project_embedded_dll_action(
    parent: Function,
    instruction: Instruction,
    callee: Function,
    expressions: tuple[_Expression, ...],
) -> IFPSAction:
    argument_text = ", ".join(expression.text for expression in expressions)
    return IFPSAction(
        action_kind="execute",
        statement=f"{parent.name}@0x{instruction.offset:X}: {callee.decl.module}::{callee.name}({argument_text})",
        native_flags=("dllcall",),
    )


def _action_signature(callee: Function) -> _ActionSignature | None:
    if callee.decl is not None and callee.decl.classname:
        qualified = (
            callee.decl.classname.casefold(),
            callee.name.casefold(),
        )
        if signature := _QUALIFIED_ACTION_SIGNATURES.get(qualified):
            return signature
    return _ACTION_SIGNATURES.get(callee.name)


def recover_function_actions(parent: Function) -> list[IFPSAction]:
    """Action calls in one IFPS function body, in bytecode order. Stack depths come from the basic-block trace,
    so a body whose stack cannot be traced raises InnoParseError."""
    parent.get_basic_blocks()
    actions: list[IFPSAction] = []
    for call_index, instruction in enumerate(parent.body):
        if instruction.opcode is not Op.Call:
            continue
        callee = instruction.operands[0]
        if not isinstance(callee, Function):
            continue
        signature = _action_signature(callee)
        embedded_module = _embedded_dll_module(callee)
        if signature is None and not embedded_module:
            continue
        expressions = _call_arguments(parent.body, call_index, callee, frozenset())
        if signature is not None:
            actions.append(_project_action(parent, instruction, callee, expressions, signature))
        else:
            actions.append(_project_embedded_dll_action(parent, instruction, callee, expressions))
    return actions
