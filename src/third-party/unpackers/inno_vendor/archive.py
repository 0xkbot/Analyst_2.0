"""
Inno Setup installer archive parser, based on the [innoextract][IE] source code and its Python port in
[Malcat][MC]; derived from binary-refinery by Jesko Hüttenhain (BSD-3-Clause).

[IE]: https://constexpr.org/innoextract/
[MC]: https://malcat.fr/
"""
import bz2
import calendar
import dataclasses
import enum
import lzma
import re
import zlib
from datetime import datetime, timezone
from hashlib import md5, sha1, sha256
from typing import NamedTuple

import pefile
from installer_text import decode_installer_text, find_windows_codec

from .ifps import IFPSFile
from .structures import InnoParseError, Struct, StructReader, StructReaderBits, decode, enum_member


class FullEncryptionUnsupported(Exception):
    """Inno 6.5+ archive whose setup headers are encrypted too; nothing past the loader can be parsed."""


class IVF(enum.IntFlag):
    NoFlag   = 0b0000 # noqa
    Legacy   = 0b0001 # noqa
    Bits16   = 0b0010 # noqa
    UTF_16   = 0b0100 # noqa
    InnoSX   = 0b1000 # noqa
    Legacy32 = 0b0001
    Legacy16 = 0b0011
    IsLegacy = 0b0011


def _enum(options, value: int, default):
    return options(value) if value in options else default


class InnoVersion(NamedTuple):
    major: int
    minor: int
    patch: int
    build: int = 0
    flags: IVF = IVF.NoFlag

    @property
    def semver(self):
        return (self.major, self.minor, self.patch, self.build)

    @property
    def unicode(self):
        return self.flags & IVF.UTF_16 == IVF.UTF_16

    @property
    def legacy(self):
        return self.flags & IVF.Legacy

    @property
    def ascii(self):
        return self.flags & IVF.UTF_16 == IVF.NoFlag

    @property
    def isx(self):
        return bool(self.flags & IVF.InnoSX)

    @property
    def bits(self):
        return 0x10 if self.flags & IVF.Bits16 else 0x20

    @classmethod
    def ParseLegacy(cls, dfn: bytes):
        v, s, _ = dfn.partition(B'\x1A')
        if s and (m := re.fullmatch(BR'i(\d+)\.(\d+)\.(\d+)--(16|32)', v)):
            major = int(m[1])
            minor = int(m[2])
            build = int(m[3])
            flags = IVF.Legacy16 if m[4] == B'16' else IVF.Legacy32
            return cls(major, minor, build, 0, flags)
        return None

    @classmethod
    def Parse(cls, dfn: bytes):
        versions: list[InnoVersion] = []
        for match in [m.groups() for m in re.finditer(rb'(.*?)\((\d+(?:\.\d+){2,3})(?:.*?\(([uU])\))?', dfn)]:
            parts = match[1].split(B'.')
            # int() rejects decimal strings longer than 4300 digits.
            if any(len(part) > 4300 for part in parts):
                return None
            sv = tuple(map(int, parts))
            sv = (sv + (0,))[:4]
            vf = IVF.NoFlag
            if sv >= (6, 3, 0) or match[2]:
                vf |= IVF.UTF_16
            if any(isx in match[0] for isx in (B'My Inno Setup Extensions', B'with ISX')):
                vf |= IVF.InnoSX
            minor, major, patch, build = sv
            versions.append(InnoVersion(minor, major, patch, build, vf))
        if len(versions) == 1:
            return versions[0]
        if len(versions) == 2:
            a, b = versions
            return InnoVersion(*max(a.semver, b.semver), a.flags | b.flags)
        return None

    def is_ambiguous(self):
        return _IS_AMBIGUOUS.get(self, True)


_I = InnoVersion

_FILE_TIME_1970_01_01 = 116444736000000000
_FILE_TIME_MAX_SECONDS = 253402300799

_IS_AMBIGUOUS = {
    _I(1, 2, 10, 0, IVF.Legacy16): False,
    _I(1, 2, 10, 0, IVF.Legacy32): False,
    _I(1, 3,  3, 0, IVF.NoFlag): False, # noqa
    _I(1, 3,  9, 0, IVF.NoFlag): False, # noqa
    _I(1, 3, 10, 0, IVF.NoFlag): False, # noqa
    _I(1, 3, 10, 0, IVF.InnoSX): False, # noqa
    _I(1, 3, 12, 1, IVF.InnoSX): False, # noqa
    _I(1, 3, 21, 0, IVF.NoFlag): True,  # noqa
    _I(1, 3, 21, 0, IVF.InnoSX): True,  # noqa
    _I(1, 3, 24, 0, IVF.NoFlag): False, # noqa
    _I(1, 3, 24, 0, IVF.InnoSX): False, # noqa
    _I(1, 3, 25, 0, IVF.NoFlag): False, # noqa
    _I(1, 3, 25, 0, IVF.InnoSX): False, # noqa
    _I(2, 0,  0, 0, IVF.NoFlag): False, # noqa
    _I(2, 0,  1, 0, IVF.NoFlag): True,  # noqa
    _I(2, 0,  2, 0, IVF.NoFlag): False, # noqa
    _I(2, 0,  5, 0, IVF.NoFlag): False, # noqa
    _I(2, 0,  6, 0, IVF.NoFlag): False, # noqa
    _I(2, 0,  6, 0, IVF.InnoSX): False, # noqa
    _I(2, 0,  7, 0, IVF.NoFlag): False, # noqa
    _I(2, 0,  8, 0, IVF.NoFlag): False, # noqa
    _I(2, 0,  8, 0, IVF.InnoSX): False, # noqa
    _I(2, 0, 10, 0, IVF.InnoSX): False, # noqa
    _I(2, 0, 11, 0, IVF.NoFlag): False, # noqa
    _I(2, 0, 11, 0, IVF.InnoSX): False, # noqa
    _I(2, 0, 17, 0, IVF.NoFlag): False, # noqa
    _I(2, 0, 17, 0, IVF.InnoSX): False, # noqa
    _I(2, 0, 18, 0, IVF.NoFlag): False, # noqa
    _I(2, 0, 18, 0, IVF.InnoSX): False, # noqa
    _I(3, 0,  0, 0, IVF.NoFlag): False, # noqa
    _I(3, 0,  1, 0, IVF.NoFlag): False, # noqa
    _I(3, 0,  1, 0, IVF.InnoSX): False, # noqa
    _I(3, 0,  3, 0, IVF.NoFlag): True,  # noqa
    _I(3, 0,  3, 0, IVF.InnoSX): True,  # noqa
    _I(3, 0,  4, 0, IVF.NoFlag): False, # noqa
    _I(3, 0,  4, 0, IVF.InnoSX): False, # noqa
    _I(3, 0,  5, 0, IVF.NoFlag): False, # noqa
    _I(3, 0,  6, 1, IVF.InnoSX): False, # noqa
    _I(4, 0,  0, 0, IVF.NoFlag): False, # noqa
    _I(4, 0,  1, 0, IVF.NoFlag): False, # noqa
    _I(4, 0,  3, 0, IVF.NoFlag): False, # noqa
    _I(4, 0,  5, 0, IVF.NoFlag): False, # noqa
    _I(4, 0,  9, 0, IVF.NoFlag): False, # noqa
    _I(4, 0, 10, 0, IVF.NoFlag): False, # noqa
    _I(4, 0, 11, 0, IVF.NoFlag): False, # noqa
    _I(4, 1,  0, 0, IVF.NoFlag): False, # noqa
    _I(4, 1,  2, 0, IVF.NoFlag): False, # noqa
    _I(4, 1,  3, 0, IVF.NoFlag): False, # noqa
    _I(4, 1,  4, 0, IVF.NoFlag): False, # noqa
    _I(4, 1,  5, 0, IVF.NoFlag): False, # noqa
    _I(4, 1,  6, 0, IVF.NoFlag): False, # noqa
    _I(4, 1,  8, 0, IVF.NoFlag): False, # noqa
    _I(4, 2,  0, 0, IVF.NoFlag): False, # noqa
    _I(4, 2,  1, 0, IVF.NoFlag): False, # noqa
    _I(4, 2,  2, 0, IVF.NoFlag): False, # noqa
    _I(4, 2,  3, 0, IVF.NoFlag): True,  # noqa
    _I(4, 2,  4, 0, IVF.NoFlag): False, # noqa
    _I(4, 2,  5, 0, IVF.NoFlag): False, # noqa
    _I(4, 2,  6, 0, IVF.NoFlag): False, # noqa
    _I(5, 0,  0, 0, IVF.NoFlag): False, # noqa
    _I(5, 0,  1, 0, IVF.NoFlag): False, # noqa
    _I(5, 0,  3, 0, IVF.NoFlag): False, # noqa
    _I(5, 0,  4, 0, IVF.NoFlag): False, # noqa
    _I(5, 1,  0, 0, IVF.NoFlag): False, # noqa
    _I(5, 1,  2, 0, IVF.NoFlag): False, # noqa
    _I(5, 1,  7, 0, IVF.NoFlag): False, # noqa
    _I(5, 1, 10, 0, IVF.NoFlag): False, # noqa
    _I(5, 1, 13, 0, IVF.NoFlag): False, # noqa
    _I(5, 2,  0, 0, IVF.NoFlag): False, # noqa
    _I(5, 2,  1, 0, IVF.NoFlag): False, # noqa
    _I(5, 2,  3, 0, IVF.NoFlag): False, # noqa
    _I(5, 2,  5, 0, IVF.NoFlag): False, # noqa
    _I(5, 2,  5, 0, IVF.UTF_16): False, # noqa
    _I(5, 3,  0, 0, IVF.NoFlag): False, # noqa
    _I(5, 3,  0, 0, IVF.UTF_16): False, # noqa
    _I(5, 3,  3, 0, IVF.NoFlag): False, # noqa
    _I(5, 3,  3, 0, IVF.UTF_16): False, # noqa
    _I(5, 3,  5, 0, IVF.NoFlag): False, # noqa
    _I(5, 3,  5, 0, IVF.UTF_16): False, # noqa
    _I(5, 3,  6, 0, IVF.NoFlag): False, # noqa
    _I(5, 3,  6, 0, IVF.UTF_16): False, # noqa
    _I(5, 3,  7, 0, IVF.NoFlag): False, # noqa
    _I(5, 3,  7, 0, IVF.UTF_16): False, # noqa
    _I(5, 3,  8, 0, IVF.NoFlag): False, # noqa
    _I(5, 3,  8, 0, IVF.UTF_16): False, # noqa
    _I(5, 3,  9, 0, IVF.NoFlag): False, # noqa
    _I(5, 3,  9, 0, IVF.UTF_16): False, # noqa
    _I(5, 3, 10, 0, IVF.NoFlag): True,  # noqa
    _I(5, 3, 10, 0, IVF.UTF_16): True,  # noqa
    _I(5, 3, 10, 1, IVF.NoFlag): False, # noqa
    _I(5, 3, 10, 1, IVF.UTF_16): False, # noqa
    _I(5, 4,  2, 0, IVF.NoFlag): True,  # noqa
    _I(5, 4,  2, 0, IVF.UTF_16): True,  # noqa
    _I(5, 4,  2, 1, IVF.NoFlag): False, # noqa
    _I(5, 4,  2, 1, IVF.UTF_16): False, # noqa
    _I(5, 5,  0, 0, IVF.NoFlag): True,  # noqa
    _I(5, 5,  0, 0, IVF.UTF_16): True,  # noqa
    _I(5, 5,  0, 1, IVF.NoFlag): False, # noqa
    _I(5, 5,  0, 1, IVF.UTF_16): False, # noqa
    _I(5, 5,  6, 0, IVF.NoFlag): False, # noqa
    _I(5, 5,  6, 0, IVF.UTF_16): False, # noqa
    _I(5, 5,  7, 0, IVF.NoFlag): True,  # noqa
    _I(5, 5,  7, 0, IVF.UTF_16): True,  # noqa
    _I(5, 5,  7, 1, IVF.NoFlag): True,  # noqa
    _I(5, 5,  7, 1, IVF.UTF_16): True,  # noqa
    _I(5, 6,  0, 0, IVF.NoFlag): False, # noqa
    _I(5, 6,  0, 0, IVF.UTF_16): False, # noqa
    _I(5, 6,  2, 0, IVF.NoFlag): False, # noqa
    _I(5, 6,  2, 0, IVF.UTF_16): False, # noqa
    _I(6, 0,  0, 0, IVF.UTF_16): False, # noqa
    _I(6, 1,  0, 0, IVF.UTF_16): False, # noqa
    _I(6, 3,  0, 0, IVF.UTF_16): False, # noqa
    _I(6, 4,  0, 0, IVF.UTF_16): False, # noqa
    _I(6, 4,  0, 1, IVF.UTF_16): False, # noqa
    _I(6, 4,  1, 0, IVF.UTF_16): False, # noqa
    _I(6, 4,  2, 0, IVF.UTF_16): False, # noqa f80c9ea
    _I(6, 4,  3, 0, IVF.UTF_16): False, # noqa 
    _I(6, 5,  0, 0, IVF.UTF_16): False, # noqa
    _I(6, 5,  1, 0, IVF.UTF_16): False, # noqa 99c1859
    _I(6, 5,  2, 0, IVF.UTF_16): False, # noqa
    _I(6, 5,  3, 0, IVF.UTF_16): False, # noqa
    _I(6, 5,  4, 0, IVF.UTF_16): False, # noqa 9610981
    _I(6, 6,  0, 0, IVF.UTF_16): False, # noqa
    _I(6, 6,  1, 0, IVF.UTF_16): False, # noqa
    _I(6, 7,  0, 0, IVF.UTF_16): False, # noqa
    _I(6, 7,  1, 0, IVF.UTF_16): False, # noqa
    _I(7, 0,  0, 1, IVF.UTF_16): False, # noqa 7.0.0-preview-2/-3: 6.7 layout, only the SetupID changed
    _I(7, 0,  0, 3, IVF.UTF_16): False, # noqa 7.0.0-beta and later: CompiledCodeVersion + Bitness layout
    _I(7, 1,  1, 0, IVF.UTF_16): False, # noqa BaseFilename removed from the header strings
}

_VERSIONS = sorted(_IS_AMBIGUOUS)


class InnoStruct(Struct):
    def __init__(self, reader: StructReader, version: InnoVersion, codec: str | None = None):
        self._read_string = lambda: decode_installer_text(bytes(reader.read_length_prefixed()),
                                                       'utf-16le' if version.unicode else codec)


class CheckSumType(enum.IntEnum):
    Missing = 0 # noqa
    Adler32 = 1 # noqa
    CRC32   = 2 # noqa
    MD5     = 3 # noqa
    SHA1    = 4 # noqa
    SHA256  = 5 # noqa

    def strong(self):
        return self.value >= 3


class Flags(enum.IntFlag):
    Empty                       = 0           # noqa
    DisableStartupPrompt        = enum.auto() # noqa
    Uninstallable               = enum.auto() # noqa
    CreateAppDir                = enum.auto() # noqa
    DisableDirPage              = enum.auto() # noqa
    DisableDirExistsWarning     = enum.auto() # noqa
    DisableProgramGroupPage     = enum.auto() # noqa
    AllowNoIcons                = enum.auto() # noqa
    AlwaysRestart               = enum.auto() # noqa
    BackSolid                   = enum.auto() # noqa
    AlwaysUsePersonalGroup      = enum.auto() # noqa
    WindowVisible               = enum.auto() # noqa
    WindowShowCaption           = enum.auto() # noqa
    WindowResizable             = enum.auto() # noqa
    WindowStartMaximized        = enum.auto() # noqa
    EnableDirDoesntExistWarning = enum.auto() # noqa
    DisableAppendDir            = enum.auto() # noqa
    Password                    = enum.auto() # noqa
    AllowRootDirectory          = enum.auto() # noqa
    DisableFinishedPage         = enum.auto() # noqa
    AdminPrivilegesRequired     = enum.auto() # noqa
    AlwaysCreateUninstallIcon   = enum.auto() # noqa
    OverwriteUninstRegEntries   = enum.auto() # noqa
    ChangesAssociations         = enum.auto() # noqa
    CreateUninstallRegKey       = enum.auto() # noqa
    UsePreviousAppDir           = enum.auto() # noqa
    BackColorHorizontal         = enum.auto() # noqa
    UsePreviousGroup            = enum.auto() # noqa
    UpdateUninstallLogAppName   = enum.auto() # noqa
    UsePreviousSetupType        = enum.auto() # noqa
    DisableReadyMemo            = enum.auto() # noqa
    AlwaysShowComponentsList    = enum.auto() # noqa
    FlatComponentsList          = enum.auto() # noqa
    ShowComponentSizes          = enum.auto() # noqa
    UsePreviousTasks            = enum.auto() # noqa
    DisableReadyPage            = enum.auto() # noqa
    AlwaysShowDirOnReadyPage    = enum.auto() # noqa
    AlwaysShowGroupOnReadyPage  = enum.auto() # noqa
    BzipUsed                    = enum.auto() # noqa
    AllowUNCPath                = enum.auto() # noqa
    UserInfoPage                = enum.auto() # noqa
    UsePreviousUserInfo         = enum.auto() # noqa
    UninstallRestartComputer    = enum.auto() # noqa
    RestartIfNeededByRun        = enum.auto() # noqa
    ShowTasksTreeLines          = enum.auto() # noqa
    ShowLanguageDialog          = enum.auto() # noqa
    DetectLanguageUsingLocale   = enum.auto() # noqa
    AllowCancelDuringInstall    = enum.auto() # noqa
    WizardImageStretch          = enum.auto() # noqa
    AppendDefaultDirName        = enum.auto() # noqa
    AppendDefaultGroupName      = enum.auto() # noqa
    EncryptionUsed              = enum.auto() # noqa
    ChangesEnvironment          = enum.auto() # noqa
    ShowUndisplayableLanguages  = enum.auto() # noqa
    SetupLogging                = enum.auto() # noqa
    SignedUninstaller           = enum.auto() # noqa
    UsePreviousLanguage         = enum.auto() # noqa
    DisableWelcomePage          = enum.auto() # noqa
    CloseApplications           = enum.auto() # noqa
    RestartApplications         = enum.auto() # noqa
    AllowNetworkDrive           = enum.auto() # noqa
    ForceCloseApplications      = enum.auto() # noqa
    AppNameHasConsts            = enum.auto() # noqa
    UsePreviousPrivileges       = enum.auto() # noqa
    WizardResizable             = enum.auto() # noqa
    UninstallLogging            = enum.auto() # noqa
    WizardModern                = enum.auto() # noqa
    WizardBorderStyled          = enum.auto() # noqa
    WizardKeepAspectRatio       = enum.auto() # noqa
    WizardLightButtonsUnstyled  = enum.auto() # noqa
    RedirectionGuard            = enum.auto() # noqa
    WizardBevelsHidden          = enum.auto() # noqa


class AutoBool(enum.IntEnum):
    Auto = 0
    No = 1
    Yes = 2

    @classmethod
    def From(cls, b):
        return AutoBool.Yes if b else AutoBool.No


class WizardStyle(enum.IntEnum):
    Classic = 0
    Modern = 1


class WizardDarkStyle(enum.IntEnum):
    Light = 0
    Dark = 1
    Dynamic = 2


class WizardLightControlStyling(enum.IntEnum):
    All = 0
    AllButButtons = 1
    OnlyRequired = 2


class StoredAlphaFormat(enum.IntEnum):
    AlphaIgnored = 0
    AlphaDefined = 1
    AlphaPremultiplied = 2


class UninstallLogMode(enum.IntEnum):
    Append = 0
    New = 1
    Overwrite = 2


class SetupStyle(enum.IntEnum):
    Classic = 0
    Modern = 1


class PrivilegesRequired(enum.IntEnum):
    Nothing = 0
    PowerUser = 1
    Admin = 2
    Lowest = 3


class PrivilegesRequiredOverrideAllowed(enum.IntFlag):
    Empty = 0
    CommandLine = 1
    Dialog = 2


class LanguageDetection(enum.IntEnum):
    UI = 0
    Locale = 1
    Nothing = 2


class CompressionMethod(enum.IntEnum):
    Store = 0
    Flate = 1
    BZip2 = 2
    LZMA1 = 3
    LZMA2 = 4

    def legacy_check(self, max: int, ver: str):
        if self.value > max:
            raise InnoParseError(F'Compression method {self.value} cannot be represented before version {ver}.')
        return self

    def legacy_conversion_pre_4_2_5(self):
        return self.legacy_check(2, '4.2.5').__class__(self.value + 1)

    def legacy_conversion_pre_4_2_6(self):
        if self == CompressionMethod.Store:
            return self
        return self.legacy_check(2, '4.2.6').__class__(self.value + 1)

    def legacy_conversion_pre_5_3_9(self):
        return self.legacy_check(3, '5.3.9')


class Architecture(enum.IntFlag):
    Unknown = 0b00000 # noqa
    X86     = 0b00001 # noqa
    AMD64   = 0b00010 # noqa
    IA64    = 0b00100 # noqa
    ARM64   = 0b01000 # noqa
    All     = 0b01111 # noqa


class PasswordType(enum.IntEnum):
    CRC32     = 0           # noqa
    Nothing   = 0           # noqa
    MD5       = enum.auto() # noqa
    SHA1      = enum.auto() # noqa
    XChaCha20 = enum.auto() # noqa


class SetupTypeEnum(enum.IntEnum):
    User = 0
    DefaultFull = 1
    DefaultCompact = 2
    DefaultCustom = 3


class SetupFlags(enum.IntFlag):
    Fixed                     = 0b00001 # noqa
    Restart                   = 0b00010 # noqa
    DisableNoUninstallWarning = 0b00100 # noqa
    Exclusive                 = 0b01000 # noqa
    DontInheritCheck          = 0b10000 # noqa


class StreamCompressionMethod(enum.IntEnum):
    Store = 0
    Flate = 1
    LZMA1 = 2


class StreamHeader(InnoStruct):
    def __init__(self, reader: StructReader, version: InnoVersion):
        super().__init__(reader, version)
        header_start = reader.tell()
        self.HeaderCrc = reader.u32()
        if version >= (6, 7, 0):
            self.CompressedSize = size = reader.u64()
        else:
            self.CompressedSize = size = reader.u32()
        if version >= (4, 0, 9):
            self.StoredSize = self.CompressedSize
            if not reader.u8():
                self.Compression = StreamCompressionMethod.Store
            elif version >= (4, 1, 6):
                self.Compression = StreamCompressionMethod.LZMA1
            else:
                self.Compression = StreamCompressionMethod.Flate
        else:
            self.UncompresedSize = reader.u32()
            if size == 0xFFFFFFFF:
                self.StoredSize = self.UncompresedSize
                self.Compression = StreamCompressionMethod.Store
            else:
                self.StoredSize = size
                self.Compression = StreamCompressionMethod.Flate
            # Add the size of a CRC32 checksum for each 4KiB subblock
            block_count, _r = divmod(self.StoredSize, 4096)
            block_count += int(bool(_r))
            self.StoredSize += 4 * block_count
        header_data = reader.getbuffer()[header_start + 4:reader.tell()]
        computed_crc = zlib.crc32(header_data) & 0xFFFFFFFF
        if self.HeaderCrc != computed_crc:
            raise InnoParseError(
                F'Compressed stream header CRC mismatch: expected 0x{self.HeaderCrc:08X}, '
                F'computed 0x{computed_crc:08X}.')


class CrcCompressedBlock(Struct):
    def __init__(self, reader: StructReader, size: int):
        self.BlockCrc = reader.u32()
        self.BlockData = reader.read_exactly(size)
        computed_crc = zlib.crc32(self.BlockData) & 0xFFFFFFFF
        if self.BlockCrc != computed_crc:
            raise InnoParseError(
                F'Compressed block CRC mismatch: expected 0x{self.BlockCrc:08X}, '
                F'computed 0x{computed_crc:08X}.')


SetupMagicToVersion = {
    B'rDlPtS\x30\x32\x87\x65\x56\x78' : _I(1, 2, 10), # noqa
    B'rDlPtS\x30\x34\x87\x65\x56\x78' : _I(4, 0,  0), # noqa
    B'rDlPtS\x30\x35\x87\x65\x56\x78' : _I(4, 0,  3), # noqa
    B'rDlPtS\x30\x36\x87\x65\x56\x78' : _I(4, 0, 10), # noqa
    B'rDlPtS\x30\x37\x87\x65\x56\x78' : _I(4, 1,  6), # noqa
    B'rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a' : _I(5, 1,  5), # noqa
    B'nS5W7d\x54\x83\xaa\x1b\x0f\x6a' : _I(5, 1,  5), # noqa
}


class TSetupLdrOffsetTable(Struct):
    def __init__(self, reader: StructReader, version: InnoVersion):
        """`version` is the layout assumed when the 12-byte table identifier is unknown."""
        start = reader.tell()
        check = reader.peek()
        self.id = bytes(reader.read(12))
        self.iv = iv = SetupMagicToVersion.get(self.id)
        # version: 6.5.0  5.1.5  4.1.6  4.0.0  1.0.0
        # offsets: 0x00C  0x00C  0x00C  0x00C  0x00C
        if iv is None:
            iv = version
        if iv >= (5, 1, 5):
            self.revision = reader.u32()
        else:
            self.revision = 0
        # offsets: 0x010  0x010  0x00C  0x00C  0x00C
        if self.revision >= 2:
            self.iv = iv = _I(6, 5, 0)
            integer = reader.u64
            crc_pad = 4
        else:
            integer = reader.u32
            crc_pad = 0
        self.total_size = integer()
        # offsets: 0x018  0x014  0x010  0x010  0x010
        self.exe_offset = integer()
        # offsets: 0x020  0x018  0x014  0x014  0x014
        self.exe_compressed_size = None if iv >= (4, 1, 6) else reader.u32()
        # offsets: 0x020  0x018  0x014  0x018  0x018
        self.exe_uncompressed_size = reader.u32()
        # offsets: 0x024  0x01C  0x018  0x01C  0x01C
        if iv >= (4, 0, 3):
            self.exe_checksum_type = CheckSumType.CRC32
        else:
            self.exe_checksum_type = CheckSumType.Adler32
        self.exe_checksum = bytes(reader.read(4))
        # offsets: 0x028  0x020  0x01C  0x020  0x020
        self.messages = reader.u32() if iv < (4, 0, 0) else None
        # offsets: 0x028  0x020  0x01C  0x020  0x024
        self.info_abs_offset = integer()
        # offsets: 0x030  0x024  0x020  0x024  0x028
        self.data_abs_offset = integer()
        # version: 6.5.0  5.1.5  4.1.6  4.0.0  1.0.0
        # offsets: 0x038  0x028  0x024  0x028  0x02C

        self.crc_padding = reader.read(crc_pad)
        check = check[:reader.tell() - start]
        self.computed_checksum = zlib.crc32(check)
        self.expected_checksum = reader.u32() if (
            iv >= (4, 0, 10)
        ) else self.computed_checksum

        self.base = min(
            self.exe_offset,
            self.info_abs_offset,
            self.data_abs_offset,
        )

        self.info_offset = self.info_abs_offset - self.base
        self.data_offset = self.data_abs_offset - self.base

    def Checked(self):
        if (_c := self.computed_checksum) != (_e := self.expected_checksum):
            raise InnoParseError(F'Invalid checksum; computed {_c:08X}, header value is {_e:08X}.')
        if self.exe_uncompressed_size < 0x100:
            raise InnoParseError(R'The EXE uncompressed size value is too low.')
        if self.info_offset < self.data_offset:
            raise InnoParseError(R'TData offset is beyond TSetup offset.')
        return self

    def MatchesBinary(self, data):
        """Validate offsets that cannot be checked from the resource blob alone.

        SetupLdr protectors sometimes change both the resource id and the 12-byte
        table identifier, while leaving a CRC-valid revision-2 table behind.  A
        mutated identifier is therefore not sufficient reason to reject the
        table, but accepting an arbitrary CRC-valid RCDATA blob would be too
        permissive.  Anchor the candidate to the real setup header and data
        stream before using it.
        """
        size = len(data)
        if not (0 < self.total_size <= size):
            return False
        if not (0 <= self.data_abs_offset < self.info_abs_offset < size):
            return False
        info_marker = B'Inno Setup Setup Data'
        if bytes(data[self.info_abs_offset:self.info_abs_offset + len(info_marker)]) != info_marker:
            return False
        chunk_prefix = B'zlb\x1a'
        return bytes(data[self.data_abs_offset:self.data_abs_offset + len(chunk_prefix)]) == chunk_prefix

    @classmethod
    def Try(cls, view: memoryview):
        try:
            # Unknown identifiers must not use the oldest layout: in a revision-2 table that misreads the revision
            # as ``total_size`` (usually 2) and can pass the no-CRC checks. The first revision-bearing layout is
            # used instead; __init__ promotes revision >= 2 to the 6.5+ 64-bit layout.
            return cls.Parse(view, _I(5, 1, 5)).Checked()
        except InnoParseError:
            return None

    @classmethod
    def FindInBinary(cls, data):
        issd = B'Inno Setup Setup Data'
        view = memoryview(data)
        if len(view) < 0x1000:
            return None
        for magic in SetupMagicToVersion:
            for match in re.finditer(re.escape(magic), view):
                if self := cls.Try(view[match.start():]):
                    ip = self.base + self.info_offset
                    if view[ip:][:len(issd)] == issd:
                        return self
        for im in re.finditer(B'%s.{20}' % issd, view):
            if (iv := InnoVersion.Parse(im[0])) is None:
                continue
            ip = im.start()
            if iv >= (6, 5, 0):
                delta = 0x38
            elif iv >= (5, 1, 5):
                delta = 0x28
            elif iv >= (4, 1, 6):
                delta = 0x24
            elif iv >= (4, 0, 0):
                delta = 0x28
            else:
                delta = 0x2C
            for dm in re.finditer(re.escape(InnoArchive.ChunkPrefix), view):
                dp = dm.start()
                rx = re.escape(dp.to_bytes(4, 'little'))
                for match in re.finditer(rx, view):
                    offset = match.start() - delta
                    if self := cls.Try(view[offset:]):
                        _ip = self.base + self.info_offset
                        if view[_ip:][:len(issd)] == issd:
                            return self


@dataclasses.dataclass
class InnoFile:
    reader: StructReader
    version: InnoVersion
    meta: 'SetupDataEntry'
    path: str = ""
    dupe: bool = False
    setup: 'SetupFile | None' = None
    compression_method: CompressionMethod | None = None

    @property
    def compression(self):
        if self.meta.Flags & SetupDataEntryFlags.ChunkCompressed:
            return self.compression_method
        return CompressionMethod.Store

    @property
    def offset(self):
        return self.meta.Offset

    @property
    def size(self):
        return self.meta.FileSize

    @property
    def chunk_offset(self):
        return self.meta.ChunkOffset

    @property
    def chunk_length(self):
        return self.meta.ChunkSize

    @property
    def checksum(self):
        return self.meta.Checksum

    @property
    def checksum_type(self):
        return self.meta.ChecksumType

    @property
    def encrypted(self):
        return bool(self.meta.Flags & SetupDataEntryFlags.ChunkEncrypted)

    @property
    def filtered(self):
        return bool(self.meta.Flags & SetupDataEntryFlags.CallInstructionOptimized)

    def check(self, data):
        t = self.checksum_type
        if t == CheckSumType.Missing:
            return None
        if t == CheckSumType.Adler32:
            return (zlib.adler32(data) & 0xFFFFFFFF).to_bytes(4, 'little')
        if t == CheckSumType.CRC32:
            return (zlib.crc32(data) & 0xFFFFFFFF).to_bytes(4, 'little')
        if t == CheckSumType.MD5:
            return md5(data).digest()
        if t == CheckSumType.SHA1:
            return sha1(data).digest()
        return sha256(data).digest()


@dataclasses.dataclass
class InnoStream:
    header: StreamHeader
    offset: int
    blocks: list[CrcCompressedBlock] = dataclasses.field(default_factory=list)

    @property
    def compression(self):
        return self.header.Compression


class InstallMode(enum.IntEnum):
    Normal     = 0           # noqa
    Silent     = enum.auto() # noqa
    VerySilent = enum.auto() # noqa


class SetupHeader(InnoStruct):

    def __init__(self, reader: StructReaderBits, version: InnoVersion, HeaderEncryption: 'SetupEncryptionHeaderV3 | None'):
        super().__init__(reader, version)

        def read_string():
            return reader.read_length_prefixed()

        read_text = self._read_string

        if version < (1, 3, 0):
            # skip uncompressed size
            reader.u32()

        if True:
            self.AppName = read_text()
            self.AppVersionedName = read_text()
        if version >= (1, 3, 0):
            self.AppId = read_text()
        if True:
            self.AppCopyright = read_text()
        if version >= (1, 3, 0):
            self.AppPublisher = read_text()
            self.AppPublisherUrl = read_text()
        if version >= (5, 1, 13):
            self.AppSupportPhone = read_text()
        if version >= (1, 3, 0):
            self.AppSupportUrl = read_text()
            self.AppUpdatesUrl = read_text()
            self.AppVersion = read_text()
        if True:
            self.DefaultDirName = read_text()
            self.DefaultGroupName = read_text()
        if version < (3, 0, 0):
            self.UninstallIconName = reader.read_length_prefixed(encoding='cp1252')
        if version < (7, 1, 1):
            self.BaseFilename = read_text()
        if (1, 3, 0) <= version < (5, 2, 5):
            self._license = reader.read_length_prefixed_ascii()
            self.InfoHead = reader.read_length_prefixed_ascii()
            self.InfoTail = reader.read_length_prefixed_ascii()
        if version >= (1, 3, 3):
            self.UninstallFilesDir = read_text()
        if version >= (1, 3, 6):
            self.UninstallName = read_text()
            self.UninstallIcon = read_text()
        if version >= (1, 3, 14):
            self.AppMutex = read_text()
        if version >= (3, 0, 0):
            self.DefaultUsername = read_text()
            self.DefaultOrganisation = read_text()
        if version >= (4, 0, 0) or version.isx and version >= (3, 0, 6, 1):
            self.DefaultSerial = read_text()
        if (4, 0, 0) <= version < (5, 2, 5) or version.isx and version >= (1, 3, 24):
            self._CompiledCode = read_string()
        elif version < (5, 2, 5):
            self._CompiledCode = B''
        if version >= (4, 2, 4):
            self.AppReadmeFile = read_text()
            self.AppContact = read_text()
            self.AppComment = read_text()
            self.AppModifyPath = read_text()
        if version >= (5, 3, 8):
            self.CreateUninstallRegistryKey = read_text()
        if version >= (5, 3, 10):
            self.Uninstallable = read_text()
        else:
            self.Uninstallable = ''
        if version >= (5, 5, 0):
            self.CloseApplicationsFilter = read_text()
        if version >= (5, 5, 6):
            self.SetupMutex = read_text()
        if version >= (5, 6, 1):
            self.ChangesEnvironment = read_text()
            self.ChangesAssociations = read_text()
        if version >= (6, 3, 0):
            self.ArchitecturesAllowed32 = read_string()
            self.ArchitecturesAllowed64 = read_string()
        if version >= (6, 4, 2):
            self.CloseApplicationsFilterExcludes = read_string()
        if version >= (6, 5, 0):
            self.SevenZipLibraryName = read_string()
        else:
            self.SevenZipLibraryName = None
        if version >= (6, 7, 0):
            self.UsePreviousAppDir = read_string()
            self.UsePreviousGroup = read_string()
            self.UsePreviousSetupType = read_string()
            self.UsePreviousTasks = read_string()
            self.UsePreviousUserInfo = read_string()
        if version >= (5, 2, 5):
            self._license = reader.read_length_prefixed_ascii()
            self.InfoHead = reader.read_length_prefixed_ascii()
            self.InfoTail = reader.read_length_prefixed_ascii()
        if version >= (5, 2, 1) and version < (5, 3, 10):
            self.UninstallerSignature = read_string()
        if version >= (5, 2, 5):
            self._CompiledCode = read_string()

        if self._CompiledCode and self._CompiledCode[:4] != B'IFPS':
            raise InnoParseError('Invalid signature in compiled code.')

        if version >= (2, 0, 6) and version.ascii:
            self.Charset = bytes(reader.read(0x20))
        else:
            self.Charset = 0

        if version >= (4, 0, 0):
            self.LanguageCount = reader.u32()
        elif version >= (2, 0, 1):
            self.LanguageCount = 1
        else:
            self.LanguageCount = 0

        if version >= (4, 2, 1):
            self.MessageCount = reader.u32()
        else:
            self.MessageCount = 0

        if version >= (4, 1, 0):
            self.PermissionCount = reader.u32()
        else:
            self.PermissionCount = 0

        if version >= (2, 0, 0) or version.isx:
            self.TypeCount = reader.u32()
            self.ComponentCount = reader.u32()
        else:
            self.TypeCount = 0
            self.ComponentCount = 0

        if version >= (2, 0, 0) or version.isx and version >= (1, 3, 17):
            self.TaskCount = reader.u32()
        else:
            self.TaskCount = 0

        self.DirectoryCount = reader.u32()

        if version >= (6, 5, 0):
            self.ISSigCount = reader.u32()
        else:
            self.ISSigCount = 0

        self.FileCount = reader.u32()
        self.DataEntryCount = reader.u32()
        self.IconCount = reader.u32()
        self.IniEntryCount = reader.u32()
        self.RegistryCount = reader.u32()
        self.DeleteCount = reader.u32()
        self.UninstallDeleteCount = reader.u32()
        self.RunCount = reader.u32()
        self.UninstallRunCount = reader.u32()

        # Inno 7.0.0.3 (jrsoftware/issrc @ is-7_0_1, Shared.Struct.pas:137) 在 17 count 后、
        # MinVersion 前插入 `CompiledCodeVersion: Cardinal` (u32) — 编码 SetupBinVersion + 高位 x64 标志。
        # Compiler.SetupCompiler.pas:7328 处写:`SetupHeader.CompiledCodeVersion := SetupBinVersion`
        # 或 = 0(无 compiled code)。运行时 Setup.MainFunc.pas:3680 校验 &$7FFFFFFF == SetupBinVersion。
        # 门槛用 >= (7, 0, 0, 2) 精准区分:7.0.0.1(preview-2/-3)仍是老 6.7.x 布局,仅 SetupID 改了名。
        if version >= (7, 0, 0, 2):
            self.CompiledCodeVersion = reader.u32()
        else:
            self.CompiledCodeVersion = 0

        if version < (1, 3, 0):
            _license_len = reader.u32()
            _infhead_len = reader.u32()
            _inftail_len = reader.u32()
        else:
            _license_len = 0
            _infhead_len = 0
            _inftail_len = 0

        self.WindowsVersion = WinVerRange(reader, version)

        self.BackColor1 = reader.u32() if (0, 0, 0) <= version < (6, 4, 0, 1) else 0
        self.BackColor2 = reader.u32() if (1, 3, 3) <= version < (6, 4, 0, 1) else 0

        if version < (5, 5, 7):
            self.LargeImageBackColor = reader.u32()
        if (2, 0, 0) <= version < (5, 0, 4) or version.isx:
            self.SmallImageBackColor = reader.u32()
        if version >= (6, 0, 0):
            if version < (6, 6, 0):
                self.WizardStyle = enum_member(WizardStyle, reader.u8())
            else:
                self.WizardStyle = None
            self.WizardResizePercentX = reader.u32()
            self.WizardResizePercentY = reader.u32()
        else:
            self.WizardStyle = WizardStyle.Classic
            self.WizardResizePercentX = 0
            self.WizardResizePercentY = 0

        if version >= (6, 6, 0):
            self.WizardDarkStyle = enum_member(WizardDarkStyle, reader.u8())
        else:
            self.WizardDarkStyle = None

        if version >= (5, 5, 7):
            self.StoredAlphaFormat = enum_member(StoredAlphaFormat, reader.u8())
        else:
            self.StoredAlphaFormat = StoredAlphaFormat.AlphaIgnored

        if version >= (6, 5, 2):
            self.LargeImageBackColor = reader.u32()
            self.SmallImageBackColor = reader.u32()
        if version >= (6, 7, 0):
            self.WizardBackColor = reader.u32()
        if version >= (6, 6, 0):
            self.LargeImageBackColorDynamicDark = reader.u32()
            self.SmallImageBackColorDynamicDark = reader.u32()
        else:
            self.LargeImageBackColorDynamicDark = None
            self.SmallImageBackColorDynamicDark = None
        if version >= (6, 7, 0):
            self.WizardBackColorDynamicDark = reader.u32()
        if version >= (6, 6, 1):
            self.WizardImageOpacity = reader.u8()
        else:
            self.WizardImageOpacity = 0
        if version >= (6, 7, 0):
            self.WizardBackImageOpacity = reader.u8()
            self.WizardLightControlStyling = enum_member(WizardLightControlStyling, reader.u8())

        if version >= (6, 5, 0):
            self.Encryption = HeaderEncryption
        elif version >= (6, 4, 0):
            self.Encryption = SetupEncryptionHeaderV2(reader)
        else:
            self.Encryption = SetupEncryptionHeaderV1(reader, version)

        if version >= (4, 0, 0):
            self.ExtraDiskSpace = reader.i64()
            self.SlicesPerDisk = reader.u32()
        else:
            self.ExtraDiskSpace = reader.u32()
            self.SlicesPerDisk = 1

        if (2, 0, 0) <= version < (5, 0, 0):
            self.InstallMode = _enum(InstallMode, reader.u8(), InstallMode.Normal)
        else:
            self.InstallMode = InstallMode.Normal
        if version >= (1, 3, 0):
            self.UninstallLogMode = enum_member(UninstallLogMode, reader.u8())
        else:
            self.UninstallLogMode = UninstallLogMode.New

        if version >= (5, 0, 0):
            self.SetupStyle = SetupStyle.Modern
        elif (2, 0, 0) <= version or version.isx and version >= (1, 3, 13):
            self.SetupStyle = enum_member(SetupStyle, reader.u8())
        else:
            self.SetupStyle = SetupStyle.Classic

        if version >= (1, 3, 6):
            self.DirExistsWarning = enum_member(AutoBool, reader.u8())
        else:
            self.DirExistsWarning = AutoBool.Auto
        if version.isx and (2, 0, 10) <= version < (3, 0, 0):
            self.CodeLineOffset = reader.u32()

        self.Flags = Flags.Empty

        if (3, 0, 0) <= version < (3, 0, 3):
            val = enum_member(AutoBool, reader.u8())
            if val == AutoBool.Auto:
                self.Flags |= Flags.RestartIfNeededByRun
            elif val == AutoBool.Yes:
                self.Flags |= Flags.AlwaysRestart

        if version >= (3, 0, 4) or version.isx and version >= (3, 0, 3):
            self.PrivilegesRequired = enum_member(PrivilegesRequired, reader.u8())
        if version >= (5, 7, 0):
            self.PrivilegesRequiredOverrideAllowed = PrivilegesRequiredOverrideAllowed(reader.u8())
        if version >= (4, 0, 10):
            self.ShowLanguageDialog = enum_member(AutoBool, reader.u8())
            self.LanguageDetection = enum_member(LanguageDetection, reader.u8())

        if version >= (4, 1, 5):
            method = enum_member(CompressionMethod, reader.u8())
            if version < (4, 2, 5):
                method = method.legacy_conversion_pre_4_2_5()
            elif version < (4, 2, 6):
                method = method.legacy_conversion_pre_4_2_6()
            elif version < (5, 3, 9):
                method = method.legacy_conversion_pre_5_3_9()
            self.CompressionMethod = method

        if version >= (6, 3, 0):
            self.ArchitecturesAllowed = Architecture.Unknown
            self.ArchitecturesInstalled64 = Architecture.Unknown
        elif version >= (5, 1, 0):
            self.ArchitecturesAllowed = Architecture(reader.u8())
            self.ArchitecturesInstalled64 = Architecture(reader.u8())
        else:
            self.ArchitecturesAllowed = Architecture.All
            self.ArchitecturesInstalled64 = Architecture.All

        if (5, 2, 1) <= version < (5, 3, 10):
            self.UninstallerOriginalSize = reader.u32()
            self.UninstallheaderCrc = reader.u32()
        if version >= (5, 3, 3):
            self.DisableDirPage = enum_member(AutoBool, reader.u8())
            self.DisableProgramGroupPage = enum_member(AutoBool, reader.u8())
        if version >= (5, 5, 0):
            self.UninstallDisplaySize = reader.u64()
        elif version >= (5, 3, 6):
            self.UninstallDisplaySize = reader.u32()
        else:
            self.UninstallDisplaySize = 0

        flags = []
        flags.append(Flags.DisableStartupPrompt)
        if version < (5, 3, 10):
            flags.append(Flags.Uninstallable)
        flags.append(Flags.CreateAppDir)
        if version < (5, 3, 3):
            flags.append(Flags.DisableDirPage)
        if version < (1, 3, 6):
            flags.append(Flags.DisableDirExistsWarning)
        if version < (5, 3, 3):
            flags.append(Flags.DisableProgramGroupPage)
        flags.append(Flags.AllowNoIcons)
        if version < (3, 0, 0) or version >= (3, 0, 3):
            flags.append(Flags.AlwaysRestart)
        if version < (1, 3, 3):
            flags.append(Flags.BackSolid)
        flags.append(Flags.AlwaysUsePersonalGroup)
        if version < (6, 4, 0):
            flags.append(Flags.WindowVisible)
            flags.append(Flags.WindowShowCaption)
            flags.append(Flags.WindowResizable)
            flags.append(Flags.WindowStartMaximized)
        flags.append(Flags.EnableDirDoesntExistWarning)
        if version < (4, 1, 2):
            flags.append(Flags.DisableAppendDir)
        flags.append(Flags.Password)
        flags.append(Flags.AllowRootDirectory)
        flags.append(Flags.DisableFinishedPage)

        if version.bits > 16:
            if version < (3, 0, 4):
                flags.append(Flags.AdminPrivilegesRequired)
            if version < (3, 0, 0):
                flags.append(Flags.AlwaysCreateUninstallIcon)
            if version < (1, 3, 6):
                flags.append(Flags.OverwriteUninstRegEntries)
            if version < (5, 6, 1):
                flags.append(Flags.ChangesAssociations)

        if version < (5, 3, 8):
            flags.append(Flags.CreateUninstallRegKey)

        if version < (6, 7, 0):
            flags.append(Flags.UsePreviousAppDir)
        if version < (6, 4, 0):
            flags.append(Flags.BackColorHorizontal)
        if version < (6, 7, 0):
            flags.append(Flags.UsePreviousGroup)
        flags.append(Flags.UpdateUninstallLogAppName)
        if version < (6, 7, 0):
            flags.append(Flags.UsePreviousSetupType)
        flags.append(Flags.DisableReadyMemo)
        flags.append(Flags.AlwaysShowComponentsList)
        flags.append(Flags.FlatComponentsList)
        flags.append(Flags.ShowComponentSizes)
        if version < (6, 7, 0):
            flags.append(Flags.UsePreviousTasks)
        flags.append(Flags.DisableReadyPage)
        flags.append(Flags.AlwaysShowDirOnReadyPage)
        flags.append(Flags.AlwaysShowGroupOnReadyPage)
        if version < (4, 1, 5):
            flags.append(Flags.BzipUsed)
        flags.append(Flags.AllowUNCPath)
        flags.append(Flags.UserInfoPage)
        if version < (6, 7, 0):
            flags.append(Flags.UsePreviousUserInfo)
        flags.append(Flags.UninstallRestartComputer)
        flags.append(Flags.RestartIfNeededByRun)
        flags.append(Flags.ShowTasksTreeLines)
        if version < (4, 0, 10):
            flags.append(Flags.ShowLanguageDialog)
        if version >= (4, 0, 1) and version < (4, 0, 10):
            flags.append(Flags.DetectLanguageUsingLocale)
        if version >= (4, 0, 9):
            flags.append(Flags.AllowCancelDuringInstall)
        if version >= (4, 1, 3):
            flags.append(Flags.WizardImageStretch)
        if version >= (4, 1, 8):
            flags.append(Flags.AppendDefaultDirName)
            flags.append(Flags.AppendDefaultGroupName)
        if (6, 5, 0) > version >= (4, 2, 2):
            flags.append(Flags.EncryptionUsed)
        if version >= (5, 0, 4) and version < (5, 6, 1):
            flags.append(Flags.ChangesEnvironment)
        if version >= (5, 1, 7) and version.ascii:
            flags.append(Flags.ShowUndisplayableLanguages)
        if version >= (5, 1, 13):
            flags.append(Flags.SetupLogging)
        if version >= (5, 2, 1):
            flags.append(Flags.SignedUninstaller)
        if version >= (5, 3, 8):
            flags.append(Flags.UsePreviousLanguage)
        if version >= (5, 3, 9):
            flags.append(Flags.DisableWelcomePage)
        if version >= (5, 5, 0):
            flags.append(Flags.CloseApplications)
            flags.append(Flags.RestartApplications)
            flags.append(Flags.AllowNetworkDrive)
        if version >= (5, 5, 7):
            flags.append(Flags.ForceCloseApplications)
        if version >= (6, 0, 0):
            flags.append(Flags.AppNameHasConsts)
            flags.append(Flags.UsePreviousPrivileges)
            flags.append(Flags.WizardResizable)
        if version >= (6, 3, 0):
            flags.append(Flags.UninstallLogging)
        if version >= (6, 6, 0):
            flags.append(Flags.WizardModern)
            flags.append(Flags.WizardBorderStyled)
            flags.append(Flags.WizardKeepAspectRatio)
            if version < (6, 7, 0):
                flags.append(Flags.WizardLightButtonsUnstyled)
        if version >= (6, 7, 0):
            flags.append(Flags.RedirectionGuard)
            flags.append(Flags.WizardBevelsHidden)

        if version >= (6, 7, 0):
            flag_offset = reader.tell()
            for flag in flags:
                if reader.read_bit():
                    self.Flags |= flag
            reader.byte_align()
            reader.seekset(flag_offset + 8)
            flagsize = 0
        else:
            flagsize, _r = divmod(len(flags), 8)
            flagsize += int(bool(_r))
            bytecheck = bytes(reader.peek(flagsize + 1 + 4 + 1))

            if bytecheck and bytecheck[0] == 0:
                if bytecheck[~0] != 0 or bytecheck[~3:~0] == B'\0\0\0':
                    reader.u8()

            for flag in flags:
                if reader.read_bit():
                    self.Flags |= flag

        if version < (3, 0, 4):
            self.PrivilegesRequired = PrivilegesRequired.Admin if (
                self.Flags & Flags.AdminPrivilegesRequired
            ) else PrivilegesRequired.Nothing

        if version < (4, 0, 10):
            self.ShowLanguageDialog = AutoBool.From(
                self.Flags & Flags.ShowLanguageDialog)
            self.LanguageDetection = LanguageDetection.Locale if (
                self.Flags & Flags.DetectLanguageUsingLocale
            ) else LanguageDetection.UI

        if version < (4, 1, 5):
            self.CompressionMethod = CompressionMethod.BZip2 if (
                self.Flags & Flags.BzipUsed
            ) else CompressionMethod.Flate

        if version < (5, 3, 3):
            self.DisableDirPage = AutoBool.From(self.Flags & Flags.DisableDirPage)
            self.DisableProgramGroupPage = AutoBool.From(self.Flags & Flags.DisableProgramGroupPage)

        if version < (1, 3, 0):
            def _read_ascii(n: int):
                return decode(reader.read(n), 'cp1252')
            self._license = _read_ascii(_license_len)
            self.InfoHead = _read_ascii(_infhead_len)
            self.InfoTail = _read_ascii(_inftail_len)

        if version < (6, 7, 0):
            reader.byte_align()

            if flagsize == 3:
                reader.u8()

    def get_script(self):
        return self._CompiledCode


class Version(InnoStruct):

    def __init__(self, reader: StructReader, version: InnoVersion):
        super().__init__(reader, version)
        self.Build = reader.u16() if version >= (1, 3, 19) else 0
        self.Minor = reader.u8()
        self.Major = reader.u8()


class WindowsVersion(InnoStruct):

    def __init__(self, reader: StructReader, version: InnoVersion):
        super().__init__(reader, version)
        self.OS = Version(reader, version)
        self.NT = Version(reader, version)
        (
            self.ServicePackMinor,
            self.ServicePackMajor,
        ) = (reader.u8(), reader.u8()) if version >= (1, 3, 19) else (0, 0)


class WinVerRange(InnoStruct):

    def __init__(self, reader: StructReader, version: InnoVersion):
        super().__init__(reader, version)
        self.Min = WindowsVersion(reader, version)
        self.Max = WindowsVersion(reader, version)


# Default codepage of each language id for installers older than 4.2.2, which do not store one.
_LANGUAGE_CODEPAGES = {
    0x0401: 'cp1256',
    0x0402: 'cp1251',
    0x0404: 'big5',
    0x0405: 'cp1250',
    0x0407: 'iso_8859_1',
    0x0408: 'cp1253',
    0x040d: 'cp1255',
    0x040e: 'cp1250',
    0x0411: 'shift_jis',
    0x0412: 'uhc',
    0x0415: 'cp1250',
    0x0418: 'cp1250',
    0x0419: 'cp1251',
    0x041a: 'cp1250',
    0x041b: 'cp1250',
    0x041c: 'cp1250',
    0x041e: 'cp874',
    0x041f: 'cp1254',
    0x0420: 'cp1256',
    0x0422: 'cp1251',
    0x0423: 'cp1251',
    0x0424: 'cp1250',
    0x0425: 'cp1257',
    0x0426: 'cp1257',
    0x0427: 'cp1257',
    0x0429: 'cp1256',
    0x042a: 'cp1258',
    0x042c: 'cp1254',
    0x042f: 'cp1251',
    0x043f: 'cp1251',
    0x0440: 'cp1251',
    0x0443: 'cp1254',
    0x0444: 'cp1251',
    0x0450: 'cp1251',
    0x0492: 'iso_8859_14',
    0x0801: 'cp1256',
    0x0804: 'gbk',
    0x081a: 'cp1250',
    0x082c: 'cp1251',
    0x0843: 'cp1251',
    0x0c01: 'cp1256',
    0x0c04: 'big5',
    0x0c1a: 'cp1251',
    0x1001: 'cp1256',
    0x1004: 'gbk',
    0x1401: 'cp1256',
    0x1404: 'big5',
    0x1801: 'cp1256',
    0x1c01: 'cp1256',
    0x2001: 'cp1256',
    0x2401: 'cp1256',
    0x2801: 'cp1256',
    0x2c01: 'cp1256',
    0x3001: 'cp1256',
    0x3401: 'cp1256',
    0x3801: 'cp1256',
    0x3c01: 'cp1256',
    0x4001: 'cp1256',
}


class LanguageId(Struct):
    def __init__(self, reader: StructReader, version: InnoVersion):
        if version < (6, 6, 0):
            self.Value = reader.i32()
        else:
            self.Value = reader.u16()


class SetupLanguage(InnoStruct):

    def __init__(self, reader: StructReader, version: InnoVersion, _: 'TSetup'):
        super().__init__(reader, version)
        read_string = self._read_string

        self.Name = read_string()
        LanguageName = reader.read_length_prefixed()

        self.DialogFont = read_string()
        self.TitleFont = read_string() if version < (6, 6, 0) else None
        self.WelcomeFont = read_string()
        self.CopyrightFont = read_string() if version < (6, 6, 0) else None
        self._data = reader.read_length_prefixed()

        if version >= (4, 0, 1):
            self.LicenseText = reader.read_length_prefixed_ascii()
            self.InfoBefore = reader.read_length_prefixed_ascii()
            self.InfoAfter = reader.read_length_prefixed_ascii()

        self.LanguageId = LanguageId(reader, version)

        if version < (4, 2, 2):
            self.Codepage = _LANGUAGE_CODEPAGES.get(self.LanguageId.Value, 'cp1252')
        elif version.ascii:
            cp = reader.u32()
            cp = cp or 1252
            self.Codepage = find_windows_codec(cp)
        else:
            if version < (5, 3, 0):
                reader.u32()
            self.Codepage = 'utf-16le'

        if version >= (4, 2, 2):
            self.LanguageName = decode_installer_text(bytes(LanguageName), 'utf-16le')
        else:
            self.LanguageName = decode_installer_text(bytes(LanguageName), self.Codepage)

        self.DialogFontSize = reader.u32()

        if version < (4, 1, 0):
            self.DialogFontStandardHeight = reader.u32()
        if version < (6, 6, 0):
            self.TitleFontSize = reader.u32()
            self.DialogFontBaseScaleHeight = None
            self.DialogFontBaseScaleWidth = None
        else:
            self.TitleFontSize = None
            self.DialogFontBaseScaleHeight = reader.u32()
            self.DialogFontBaseScaleWidth = reader.u32()

        self.WelcomeFontSize = reader.u32()

        if version < (6, 6, 0):
            self.CopyrightFontSize = reader.u32()
        else:
            self.CopyrightFontSize = None

        if version >= (5, 2, 3):
            self.RightToLeft = reader.u8()


class SetupEncryptionScope(enum.IntEnum):
    NoEncryption = 0
    Files = 1
    Full = 2


class SetupEncryptionNonce(Struct):
    def __init__(self, reader: StructReader):
        self.RandomXorChunkStart = reader.u64()
        self.RandomXorFirstSlice = reader.u32()
        self.RemainingWords = [reader.u32() for _ in range(3)]


class XChaChaParams(Struct):
    def __init__(self, reader: StructReader):
        self.KDFSalt = bytes(reader.read_exactly(16))
        self.KDFIterations = reader.u32()
        self.BaseNonce = SetupEncryptionNonce(reader)


class SetupEncryptionHeaderV1(Struct):
    def __init__(self, reader: StructReader, version: InnoVersion):
        self.Scope = SetupEncryptionScope.Files
        if version >= (6, 4, 0):
            raise InnoParseError(F'Invalid version {version} for V1 encryption header!')
        elif version >= (5, 3, 9):
            self.PasswordType = PasswordType.SHA1
            self.PasswordTest = bytes(reader.read(20))
        elif version >= (4, 2, 0):
            self.PasswordType = PasswordType.MD5
            self.PasswordTest = bytes(reader.read(16))
        else:
            self.PasswordType = PasswordType.CRC32
            self.PasswordTest = bytes(reader.read(4))
        if version >= (4, 2, 2):
            self.PasswordSalt = bytes(reader.read(8))
        else:
            self.PasswordSalt = B''


class SetupEncryptionHeaderV2(Struct):
    def __init__(self, reader: StructReader):
        self.Scope = SetupEncryptionScope.Files
        self.PasswordType = PasswordType.XChaCha20
        self.PasswordTest = bytes(reader.read(4))
        self.Derivation = XChaChaParams(reader)


class SetupEncryptionHeaderV3(Struct):
    def __init__(self, reader: StructReader):
        self.Scope = enum_member(SetupEncryptionScope, reader.u8())
        self.PasswordType = PasswordType.XChaCha20
        self.Derivation = XChaChaParams(reader)
        self.PasswordTest = bytes(reader.read(4))


class SetupISSignature(InnoStruct):
    def __init__(self, reader: StructReader, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)
        read_string = self._read_string
        self.PublicX = read_string()
        self.PublicY = read_string()
        self.RuntimeID = read_string()


class SetupMessage(InnoStruct):

    def __init__(self, reader: StructReader, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)
        self.EncodedName = self._read_string()
        self._raw_value = reader.read_length_prefixed()
        self._language_index = index = reader.i32()
        # Negative indices select from the end, matching the upstream lookup (-1 marks a message for all languages).
        if -len(parent.Languages) <= index < len(parent.Languages):
            self._language_value = parent.Languages[index]
            codec = self._language_value.Codepage
        else:
            self._language_value = None
            codec = None
        self.Value = decode_installer_text(bytes(self._raw_value), codec)


class SetupType(InnoStruct):

    def __init__(self, reader: StructReader, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)
        read_string = self._read_string
        self.Name = read_string()
        self.Description = read_string()
        if version >= (4, 0, 1):
            self.Languages = read_string()
        if version >= (4, 0, 0) or version.isx and version >= (1, 3, 24):
            self.Check = read_string()
        self.WindowsVersion = WinVerRange(reader, version)
        self.CustsomTypeCode = reader.u8()
        if version >= (4, 0, 3):
            self.SetupType = enum_member(SetupTypeEnum, reader.u8())
        else:
            self.SetupType = SetupTypeEnum.User
        if version >= (4, 0, 0):
            self.Size = reader.u64()
        else:
            self.Size = reader.u32()


class SetupComponent(InnoStruct):

    def __init__(self, reader: StructReader, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)
        read_string = self._read_string
        self.Name = read_string()
        self.Description = read_string()
        self.Types = read_string()
        if version >= (4, 0, 1):
            self.Languages = read_string()
        if version >= (4, 0, 0) or version.isx and version >= (1, 3, 24):
            self.Check = read_string()
        if version >= (4, 0, 0):
            self.ExtraDiskSpace = reader.u64()
        if version >= (6, 7, 0):
            self.Level = reader.u8()
        elif version >= (4, 0, 0) or version.isx and version >= (3, 0, 3):
            self.Level = reader.u32()
        else:
            self.Level = 0
        if version >= (4, 0, 0) or version.isx and version >= (3, 0, 4):
            self.Used = bool(reader.u8())
        else:
            self.Used = True
        if True:
            self.WindowsVersion = WinVerRange(reader, version)
            self.Flags = SetupFlags(reader.u8())
        if version >= (4, 0, 0):
            self.Size = reader.u64()
        elif version >= (2, 0, 0) or version.isx and version >= (1, 3, 24):
            self.Size = reader.u32()


class SetupTaskFlags(enum.IntFlag):
    Empty            = 0           # noqa
    Exclusive        = enum.auto() # noqa
    Unchecked        = enum.auto() # noqa
    Restart          = enum.auto() # noqa
    CheckedOne       = enum.auto() # noqa
    DontInheritCheck = enum.auto() # noqa


class SetupTask(InnoStruct):

    def __init__(self, reader: StructReaderBits, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)
        read_string = self._read_string

        self.Name = read_string()
        self.Description = read_string()
        self.GroupDescription = read_string()
        self.Components = read_string()

        if version >= (4, 0, 1):
            self.Languages = read_string()
        if version >= (4, 0, 0) or version.isx and version >= (1, 3, 24):
            self.Check = read_string()
        if version >= (6, 7, 0):
            self.Level = reader.u8()
        elif version >= (4, 0, 0) or version.isx and version >= (3, 0, 3):
            self.Level = reader.u32()
        else:
            self.Level = 0
        if version >= (4, 0, 0) or version.isx and version >= (3, 0, 4):
            self.Used = bool(reader.u8())
        else:
            self.Used = True
        if True:
            self.WindowsVersion = WinVerRange(reader, version)

        self.Flags = SetupTaskFlags.Empty

        def flagbit(f):
            self.Flags |= f if reader.read_bit() else 0

        if True:
            flagbit(SetupTaskFlags.Exclusive)
            flagbit(SetupTaskFlags.Unchecked)
        if version >= (2, 0, 5):
            flagbit(SetupTaskFlags.Restart)
        if version >= (2, 0, 6):
            flagbit(SetupTaskFlags.CheckedOne)
        if version >= (4, 2, 3):
            flagbit(SetupTaskFlags.DontInheritCheck)

        reader.byte_align()


class SetupCondition(InnoStruct):

    def __init__(self, reader: StructReader, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)
        read_string = self._read_string
        if version >= (2, 0, 0) or version.isx and version >= (1, 3, 8):
            self.Components = read_string()
        if version >= (2, 0, 0) or version.isx and version >= (1, 3, 17):
            self.Tasks = read_string()
        if version >= (4, 0, 1):
            self.Languages = read_string()
        if version >= (4, 0, 0) or version.isx and version >= (1, 3, 24):
            self.Check = read_string()
        else:
            self.Check = None
        if version >= (4, 1, 0):
            self.AfterInstall = read_string()
            self.BeforeInstall = read_string()


class SetupDirectoryFlags(enum.IntFlag):
    Empty                = 0           # noqa
    NeverUninstall       = enum.auto() # noqa
    DeleteAfterInstall   = enum.auto() # noqa
    AlwaysUninstall      = enum.auto() # noqa
    SetNtfsCompression   = enum.auto() # noqa
    UnsetNtfsCompression = enum.auto() # noqa


class SetupDirectory(InnoStruct):

    def __init__(self, reader: StructReaderBits, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)
        read_string = self._read_string

        if version < (1, 3, 0):
            self.UncompressedSize = reader.u32()
        if True:
            self.Name = read_string()
            self.Condition = SetupCondition(reader, version, parent)

        if (4, 0, 11) <= version < (4, 1, 0):
            self.Permissions = read_string()
        if version >= (2, 0, 11):
            self.Attributes = reader.u32()

        self.WindowsVersion = WinVerRange(reader, version)

        if version >= (4, 1, 0):
            self.Permissions = reader.u16()

        self.Flags = SetupDirectoryFlags.Empty

        def flagbit(f):
            self.Flags |= f if reader.read_bit() else 0
        flagbit(SetupDirectoryFlags.NeverUninstall)
        flagbit(SetupDirectoryFlags.DeleteAfterInstall)
        flagbit(SetupDirectoryFlags.AlwaysUninstall)
        flagbit(SetupDirectoryFlags.SetNtfsCompression)
        flagbit(SetupDirectoryFlags.UnsetNtfsCompression)
        reader.byte_align()


class SetupPermission(InnoStruct):

    def __init__(self, reader: StructReader, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)
        self.Permission = reader.read_length_prefixed()


class SetupFileFlags(enum.IntFlag):
    Empty                              = 0           # noqa
    ConfirmOverwrite                   = enum.auto() # noqa
    NeverUninstall                     = enum.auto() # noqa
    RestartReplace                     = enum.auto() # noqa
    DeleteAfterInstall                 = enum.auto() # noqa
    RegisterServer                     = enum.auto() # noqa
    RegisterTypeLib                    = enum.auto() # noqa
    SharedFile                         = enum.auto() # noqa
    IsReadmeFile                       = enum.auto() # noqa
    CompareTimeStamp                   = enum.auto() # noqa
    FontIsNotTrueType                  = enum.auto() # noqa
    SkipIfSourceDoesntExist            = enum.auto() # noqa
    OverwriteReadOnly                  = enum.auto() # noqa
    OverwriteSameVersion               = enum.auto() # noqa
    CustomDestName                     = enum.auto() # noqa
    OnlyIfDestFileExists               = enum.auto() # noqa
    NoRegError                         = enum.auto() # noqa
    UninsRestartDelete                 = enum.auto() # noqa
    OnlyIfDoesntExist                  = enum.auto() # noqa
    IgnoreVersion                      = enum.auto() # noqa
    PromptIfOlder                      = enum.auto() # noqa
    DontCopy                           = enum.auto() # noqa
    UninsRemoveReadOnly                = enum.auto() # noqa
    RecurseSubDirsExternal             = enum.auto() # noqa
    ReplaceSameVersionIfContentsDiffer = enum.auto() # noqa
    DontVerifyChecksum                 = enum.auto() # noqa
    UninsNoSharedFilePrompt            = enum.auto() # noqa
    CreateAllSubDirs                   = enum.auto() # noqa
    Bits32                             = enum.auto() # noqa
    Bits64                             = enum.auto() # noqa
    ExternalSizePreset                 = enum.auto() # noqa
    SetNtfsCompression                 = enum.auto() # noqa
    UnsetNtfsCompression               = enum.auto() # noqa
    GacInstall                         = enum.auto() # noqa
    Download                           = enum.auto() # noqa
    ExtractArchive                     = enum.auto() # noqa


class SetupFileType(enum.IntEnum):
    UserFile = 0
    UninstExe = 1
    RegSvrExe = 2


class SetupFileCopyMode(enum.IntEnum):
    Normal                  = 0           # noqa
    IfDoesntExist           = enum.auto() # noqa
    AlwaysOverwrite         = enum.auto() # noqa
    AlwaysSkipIfSameOrOlder = enum.auto() # noqa


class SetupFileVerificationType(enum.IntEnum):
    Nothing  = 0           # noqa
    Hash     = enum.auto() # noqa
    ISSig    = enum.auto() # noqa


class SetupFileVerification(InnoStruct):

    def __init__(self, reader: StructReader, version: InnoVersion):
        super().__init__(reader, version)
        self.ISSigAllowedKeys = reader.read_length_prefixed_ascii()
        self.Hash = reader.read_exactly(32)
        self.Type = _enum(SetupFileVerificationType, reader.u8(), SetupFileVerificationType.Nothing)


class SetupEntryBitness(enum.IntEnum):
    InstallDefault = 0
    Bits32 = 1
    Bits64 = 2
    Native = 3
    CurrentProcess = 4


class SetupFile(InnoStruct):

    def __init__(self, reader: StructReaderBits, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)
        read_string = self._read_string

        if version < (1, 3, 0):
            self.UncompressedSize = reader.u32()
        else:
            self.UncompressedSize = None
        if True:
            self.Source = read_string()
            self.Destination = read_string()
            self.InstallFontName = read_string()
        if version >= (5, 2, 5):
            self.StrongAssemblyName = read_string()
        else:
            self.StrongAssemblyName = None

        self.Condition = SetupCondition(reader, version, parent)

        if version >= (6, 5, 0):
            self.Excludes = read_string()
            self.DownloadISSigSource = read_string()
            self.DownloadUserName = read_string()
            self.DownloadPassword = read_string()
            self.ExtractArchivePassword = read_string()
            self.Verification = SetupFileVerification(reader, version)
        else:
            self.Excludes = None
            self.DownloadISSigSource = None
            self.DownloadUserName = None
            self.DownloadPassword = None
            self.ExtractArchivePassword = None
            self.Verification = None

        self.WindowsVersion = WinVerRange(reader, version)

        self.Location = reader.u32()
        self.Attributes = reader.u32()
        self.ExternalSize = reader.u64() if version >= (4, 0, 0) else reader.u32()

        self.Flags = SetupFileFlags.Empty

        if version < (3, 0, 5):
            copy = _enum(SetupFileCopyMode, reader.u8(), SetupFileCopyMode.Normal)
            if copy == SetupFileCopyMode.AlwaysSkipIfSameOrOlder:
                pass
            elif copy == SetupFileCopyMode.Normal:
                self.Flags |= SetupFileFlags.PromptIfOlder
            elif copy == SetupFileCopyMode.IfDoesntExist:
                self.Flags |= SetupFileFlags.OnlyIfDoesntExist | SetupFileFlags.PromptIfOlder
            elif copy == SetupFileCopyMode.AlwaysOverwrite:
                self.Flags |= SetupFileFlags.IgnoreVersion | SetupFileFlags.PromptIfOlder

        if version >= (4, 1, 0):
            self.Permissions = reader.u16()
        else:
            self.Permissions = None

        # Inno 7.0.0.3 (issrc Shared.Struct.pas:292):TSetupFileEntry 在 PermissionsEntry 后、
        # Options 前插入 `Bitness: TSetupEntryBitness` (u8 枚举 0..4)。同版本同步移除 Options 里
        # `fo32Bit`/`fo64Bit` 两位(位掩码收窄),Bitness 承接 32/64/native/current 语义。
        # 门槛同 SetupHeader.CompiledCodeVersion:仅 7.0.0.2+ 生效(preview-2/-3 仍老布局)。
        if version >= (7, 0, 0, 2):
            self.Bitness = enum_member(SetupEntryBitness, reader.u8())
        else:
            self.Bitness = None

        def flagbit(f):
            self.Flags |= f if reader.read_bit() else 0

        flagstart = reader.tell()

        if True:
            flagbit(SetupFileFlags.ConfirmOverwrite)
            flagbit(SetupFileFlags.NeverUninstall)
            flagbit(SetupFileFlags.RestartReplace)
            flagbit(SetupFileFlags.DeleteAfterInstall)
        if version.bits > 16:
            flagbit(SetupFileFlags.RegisterServer)
            flagbit(SetupFileFlags.RegisterTypeLib)
            flagbit(SetupFileFlags.SharedFile)
        if version < (2, 0, 0) and not version.isx:
            flagbit(SetupFileFlags.IsReadmeFile)
        if True:
            flagbit(SetupFileFlags.CompareTimeStamp)
            flagbit(SetupFileFlags.FontIsNotTrueType)
        if version >= (1, 2, 5):
            flagbit(SetupFileFlags.SkipIfSourceDoesntExist)
        if version >= (1, 2, 6):
            flagbit(SetupFileFlags.OverwriteReadOnly)
        if version >= (1, 3, 21):
            flagbit(SetupFileFlags.OverwriteSameVersion)
            flagbit(SetupFileFlags.CustomDestName)
        if version >= (1, 3, 25):
            flagbit(SetupFileFlags.OnlyIfDestFileExists)
        if version >= (2, 0, 5):
            flagbit(SetupFileFlags.NoRegError)
        if version >= (3, 0, 1):
            flagbit(SetupFileFlags.UninsRestartDelete)
        if version >= (3, 0, 5):
            flagbit(SetupFileFlags.OnlyIfDoesntExist)
            flagbit(SetupFileFlags.IgnoreVersion)
            flagbit(SetupFileFlags.PromptIfOlder)
        if version >= (4, 0, 0) or version.isx and version >= (3, 0, 6, 1):
            flagbit(SetupFileFlags.DontCopy)
        if version >= (4, 0, 5):
            flagbit(SetupFileFlags.UninsRemoveReadOnly)
        if version >= (4, 1, 8):
            flagbit(SetupFileFlags.RecurseSubDirsExternal)
        if version >= (4, 2, 1):
            flagbit(SetupFileFlags.ReplaceSameVersionIfContentsDiffer)
        if version >= (4, 2, 5):
            flagbit(SetupFileFlags.DontVerifyChecksum)
        if version >= (5, 0, 3):
            flagbit(SetupFileFlags.UninsNoSharedFilePrompt)
        if version >= (5, 1, 0):
            flagbit(SetupFileFlags.CreateAllSubDirs)
        if (5, 1, 2) <= version < (7, 0, 0, 2):    # Bits32/Bits64 flag bits removed in 7.0.0.3+(用 Bitness 字段承接)
            flagbit(SetupFileFlags.Bits32)
            flagbit(SetupFileFlags.Bits64)
        if version >= (5, 2, 0):
            flagbit(SetupFileFlags.ExternalSizePreset)
            flagbit(SetupFileFlags.SetNtfsCompression)
            flagbit(SetupFileFlags.UnsetNtfsCompression)
        if version >= (5, 2, 5):
            flagbit(SetupFileFlags.GacInstall)
        if version >= (6, 5, 0):
            flagbit(SetupFileFlags.Download)
            flagbit(SetupFileFlags.ExtractArchive)

        reader.byte_align()

        if version >= (6, 7, 0):
            consumed = reader.tell() - flagstart
            remaining = 8 - consumed
            if remaining > 0:
                reader.seekrel(remaining)
        elif reader.tell() - flagstart == 3:
            reader.u8()

        self.Type = enum_member(SetupFileType, reader.u8())


class SetupIconCloseSetting(enum.IntEnum):
    NoSetting       = 0           # noqa
    CloseOnExit     = enum.auto() # noqa
    DontCloseOnExit = enum.auto() # noqa


class SetupIconFlags(enum.IntFlag):
    Empty                              = 0           # noqa
    NeverUninstall                     = enum.auto() # noqa
    RunMinimized                       = enum.auto() # noqa
    CreateOnlyIfFileExists             = enum.auto() # noqa
    UseAppPaths                        = enum.auto() # noqa
    FolderShortcut                     = enum.auto() # noqa
    ExcludeFromShowInNewInstall        = enum.auto() # noqa
    PreventPinning                     = enum.auto() # noqa
    HasAppUserModelToastActivatorCLSID = enum.auto() # noqa


class SetupIcon(InnoStruct):

    def __init__(self, reader: StructReaderBits, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)

        if version < (1, 3, 0):
            reader.u32()

        self.Name = self._read_string()
        self.FileName = self._read_string()
        self.Parameters = self._read_string()
        self.WorkingDir = self._read_string()
        self.IconFile = self._read_string()
        self.Comment = self._read_string()

        self.Condition = SetupCondition(reader, version, parent)

        if version >= (5, 3, 5):
            self.AppUserModelId = self._read_string()
        if version >= (6, 1, 0):
            self.AppUserModelToastActivatorCLSID = str(reader.read_guid())

        self.WindowsVersion = WinVerRange(reader, version)
        self.IconIndex = reader.i32()

        if version >= (1, 3, 24):
            self.ShowCommand = reader.i32()
        else:
            self.ShowCommand = 1

        if version >= (1, 3, 15):
            self.CloseOnExit = _enum(SetupIconCloseSetting, reader.u8(), SetupIconCloseSetting.NoSetting)
        else:
            self.CloseOnExit = SetupIconCloseSetting.NoSetting

        self.HotKey = reader.u16() if version >= (2, 0, 7) else 0

        self.Flags = SetupIconFlags.Empty

        def flagbit(f):
            self.Flags |= f if reader.read_bit() else 0
        if True:
            flagbit(SetupIconFlags.NeverUninstall)
        if version < (1, 3, 26):
            flagbit(SetupIconFlags.RunMinimized)
        if True:
            flagbit(SetupIconFlags.CreateOnlyIfFileExists)
        if version.bits > 16:
            flagbit(SetupIconFlags.UseAppPaths)
        if version >= (5, 0, 3) and version < (6, 3, 0):
            flagbit(SetupIconFlags.FolderShortcut)
        if version >= (5, 4, 2):
            flagbit(SetupIconFlags.ExcludeFromShowInNewInstall)
        if version >= (5, 5, 0):
            flagbit(SetupIconFlags.PreventPinning)
        if version >= (6, 1, 0):
            flagbit(SetupIconFlags.HasAppUserModelToastActivatorCLSID)
        reader.byte_align()


class SetupIniFlags(enum.IntFlag):
    Empty                     = 0           # noqa
    CreateKeyIfDoesntExist    = enum.auto() # noqa
    UninsDeleteEntry          = enum.auto() # noqa
    UninsDeleteEntireSection  = enum.auto() # noqa
    UninsDeleteSectionIfEmpty = enum.auto() # noqa
    HasValue                  = enum.auto() # noqa


class SetupIniEntry(InnoStruct):

    def __init__(self, reader: StructReader, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)

        if version < (1, 3, 0):
            reader.u8()

        if not (IniFile := self._read_string()):
            IniFile = '{windows}/WIN.INI'
        self.IniFile = IniFile

        self.Section = self._read_string()
        self.Key = self._read_string()
        self.Codepage = self._read_string()
        self.Condition = SetupCondition(reader, version, parent)
        self.WindowsVersion = WinVerRange(reader, version)
        self.Flags = SetupIniFlags(reader.u8())


class SetupRegistryFlags(enum.IntFlag):
    Empty                       = 0           # noqa
    CreateValueIfDoesntExist    = enum.auto() # noqa
    UninsDeleteValue            = enum.auto() # noqa
    UninsClearValue             = enum.auto() # noqa
    UninsDeleteEntireKey        = enum.auto() # noqa
    UninsDeleteEntireKeyIfEmpty = enum.auto() # noqa
    PreserveStringType          = enum.auto() # noqa
    DeleteKey                   = enum.auto() # noqa
    DeleteValue                 = enum.auto() # noqa
    NoError                     = enum.auto() # noqa
    DontCreateKey               = enum.auto() # noqa
    Bits32                      = enum.auto() # noqa
    Bits64                      = enum.auto() # noqa


class SetupRegistryEntry(InnoStruct):

    def __init__(self, reader: StructReaderBits, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)

        if version < (1, 3, 0):
            reader.u32()

        if True:
            self.Key = self._read_string()
        if version.bits > 16:
            self.Name = self._read_string()
        if True:
            self.Value = reader.read_length_prefixed()
            self.Condition = SetupCondition(reader, version, parent)
        if (4, 0, 11) <= version < (4, 1, 0):
            self.Permissions = reader.read_length_prefixed()

        self.WindowsVersion = WinVerRange(reader, version)
        self.Hive = reader.u32() & 0x7FFFFFFF if version.bits > 16 else None
        self.Permissions = reader.u16() if version >= (4, 1, 0) else None
        # Raw ValueType byte: an unknown value is reported per entry instead of rejecting the whole setup.
        self.Type = reader.u8()
        self.Bitness = (
            enum_member(SetupEntryBitness, reader.u8())
            if version >= (7, 0, 0, 2)
            else None
        )

        self.Flags = SetupRegistryFlags.Empty

        def flagbit(f):
            self.Flags |= f if reader.read_bit() else 0

        if version.bits > 16:
            flagbit(SetupRegistryFlags.CreateValueIfDoesntExist)
            flagbit(SetupRegistryFlags.UninsDeleteValue)
        if True:
            flagbit(SetupRegistryFlags.UninsClearValue)
            flagbit(SetupRegistryFlags.UninsDeleteEntireKey)
            flagbit(SetupRegistryFlags.UninsDeleteEntireKeyIfEmpty)
        if version >= (1, 2, 6):
            flagbit(SetupRegistryFlags.PreserveStringType)
        if version >= (1, 3, 9):
            flagbit(SetupRegistryFlags.DeleteKey)
            flagbit(SetupRegistryFlags.DeleteValue)
        if version >= (1, 3, 12):
            flagbit(SetupRegistryFlags.NoError)
        if version >= (1, 3, 16):
            flagbit(SetupRegistryFlags.DontCreateKey)
        if (5, 1, 0) <= version < (7, 0, 0, 2):
            flagbit(SetupRegistryFlags.Bits32)
            flagbit(SetupRegistryFlags.Bits64)

        reader.byte_align()


class SetupDeleteType(enum.IntEnum):
    Files           = 0           # noqa
    FilesAndSubdirs = enum.auto() # noqa
    DirIfEmpty      = enum.auto() # noqa


class SetupDeleteEntry(InnoStruct):

    def __init__(self, reader: StructReader, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)
        if version < (1, 3, 0):
            reader.u32()
        self.Name = self._read_string()
        self.Condition = SetupCondition(reader, version, parent)
        self.WindowsVersion = WinVerRange(reader, version)
        self.Type = enum_member(SetupDeleteType, reader.u8())


class SetupRunWait(enum.IntEnum):
    UntilTerminated = 0 # noqa
    NoWait          = 1 # noqa
    UntilIdle       = 2 # noqa


class SetupRunFlags(enum.IntFlag):
    Empty             = 0           # noqa
    ShellExec         = enum.auto() # noqa
    SkipIfDoesntExist = enum.auto() # noqa
    PostInstall       = enum.auto() # noqa
    Unchecked         = enum.auto() # noqa
    SkipIfSilent      = enum.auto() # noqa
    SkipIfNotSilent   = enum.auto() # noqa
    HideWizard        = enum.auto() # noqa
    Bits32            = enum.auto() # noqa
    Bits64            = enum.auto() # noqa
    RunAsOriginalUser = enum.auto() # noqa
    DontLogParameters = enum.auto() # noqa
    LogOutput         = enum.auto() # noqa


class SetupRunEntry(InnoStruct):

    def __init__(self, reader: StructReaderBits, version: InnoVersion, parent: 'TSetup'):
        super().__init__(reader, version, parent.Codec)
        if version < (1, 3, 0):
            reader.u8()
        self.Name = self._read_string()
        self.Parameters = self._read_string()
        self.WorkingDir = self._read_string()

        if version >= (1, 3, 9):
            self.RunOnceId = self._read_string()
        if version >= (2, 0, 2):
            self.StatusMessage = self._read_string()
        if version >= (5, 1, 13):
            self.Verb = self._read_string()
        if version >= (2, 0, 0) or version.isx:
            self.Description = self._read_string()

        self.Condition = SetupCondition(reader, version, parent)
        self.OnLog = self._read_string() if version >= (7, 0, 0, 2) else None
        self.WindowsVersion = WinVerRange(reader, version)
        self.ShowCommand = reader.u32() if version >= (1, 3, 24) else 0
        self.Wait = enum_member(SetupRunWait, reader.u8())
        self.Bitness = (
            enum_member(SetupEntryBitness, reader.u8())
            if version >= (7, 0, 0, 2)
            else None
        )

        self.Flags = SetupRunFlags.Empty

        def flagbit(f):
            self.Flags |= f if reader.read_bit() else 0

        if version >= (1, 2, 3):
            flagbit(SetupRunFlags.ShellExec)
        if version >= (1, 3, 9) or version.isx and version >= (1, 3, 8):
            flagbit(SetupRunFlags.SkipIfDoesntExist)
        if version >= (2, 0, 0):
            flagbit(SetupRunFlags.PostInstall)
            flagbit(SetupRunFlags.Unchecked)
            flagbit(SetupRunFlags.SkipIfSilent)
            flagbit(SetupRunFlags.SkipIfNotSilent)
        if version >= (2, 0, 8):
            flagbit(SetupRunFlags.HideWizard)
        if (5, 1, 10) <= version < (7, 0, 0, 2):
            flagbit(SetupRunFlags.Bits32)
            flagbit(SetupRunFlags.Bits64)
        if version >= (5, 2, 0):
            flagbit(SetupRunFlags.RunAsOriginalUser)
        if version >= (6, 1, 0):
            flagbit(SetupRunFlags.DontLogParameters)
        if version >= (6, 3, 0):
            flagbit(SetupRunFlags.LogOutput)

        reader.byte_align()


class TSetup(InnoStruct):

    def __init__(self, reader: StructReaderBits, version: InnoVersion, encryption: SetupEncryptionHeaderV3 | None):
        super().__init__(reader, version)
        self.Header = h = SetupHeader(reader, version, encryption)

        def _array(count: int, parser: type[Struct]) -> list:
            return [parser.Parse(reader, version, self) for _ in range(count)]

        self.Languages = _array(h.LanguageCount, SetupLanguage)
        if version.unicode:
            self.Codec = 'utf-16le'
        else:
            # LanguageCodePage describes messages, not the compiler machine's global ANSI strings.
            self.Codec = None

        if h.Uninstallable == 'yes':
            h.Flags |= Flags.Uninstallable

        if version < (4, 0, 0):
            self._load_wizard_and_decompressor(reader, version)

        self.Messages               = _array(h.MessageCount,         SetupMessage)       # noqa
        self.Permissions            = _array(h.PermissionCount,      SetupPermission)    # noqa
        self.Types                  = _array(h.TypeCount,            SetupType)          # noqa
        self.Components             = _array(h.ComponentCount,       SetupComponent)     # noqa
        self.Tasks                  = _array(h.TaskCount,            SetupTask)          # noqa
        self.Directories            = _array(h.DirectoryCount,       SetupDirectory)     # noqa
        self.ISSignatures           = _array(h.ISSigCount,           SetupISSignature)   # noqa
        self.Files                  = _array(h.FileCount,            SetupFile)          # noqa

        self._DecompressDLL = None
        self._DecryptionDLL = None

        self.Icons                  = _array(h.IconCount,            SetupIcon)          # noqa
        self.IniEntries             = _array(h.IniEntryCount,        SetupIniEntry)      # noqa
        self.RegistryEntries        = _array(h.RegistryCount,        SetupRegistryEntry) # noqa
        self.DeleteEntries          = _array(h.DeleteCount,          SetupDeleteEntry)   # noqa
        self.UninstallDeleteEntries = _array(h.UninstallDeleteCount, SetupDeleteEntry)   # noqa
        self.RunEntries             = _array(h.RunCount,             SetupRunEntry)      # noqa
        self.UninstallRunEntries    = _array(h.UninstallRunCount,    SetupRunEntry)      # noqa

        if version >= (4, 0, 0):
            self._load_wizard_and_decompressor(reader, version)

    def _load_wizard_and_decompressor(self, reader: StructReader, version: InnoVersion):
        if True:
            self._WizardImagesLarge = self._load_wizard_images(reader, version)
        if version >= (2, 0, 0) or version.isx:
            self._WizardImagesSmall = self._load_wizard_images(reader, version)
        method = self.Header.CompressionMethod
        crypto = self.Header.Flags & Flags.EncryptionUsed and version < (6, 4, 0)
        has7zip = bool(self.Header.SevenZipLibraryName)
        hasDLL = (False
            or method == CompressionMethod.BZip2
            or method == CompressionMethod.LZMA1 and version == (4, 1, 5)
            or method == CompressionMethod.Flate and version >= (4, 2, 6))
        self._DecompressDLL = reader.read_length_prefixed() if hasDLL else None
        self._SevenZipDLL = reader.read_length_prefixed() if has7zip else None
        self._DecryptionDLL = reader.read_length_prefixed() if crypto else None

    def _load_wizard_images(self, reader: StructReader, version: InnoVersion):
        count = reader.u32() if version >= (5, 6, 0) else 1
        img = [reader.read_length_prefixed() for _ in range(count)]
        if version < (5, 6, 0) and img and not img[0]:
            img.clear()
        return img


class SetupDataEntryFlags(enum.IntFlag):
    Empty                    = 0           # noqa    
    VersionInfoValid         = enum.auto() # noqa
    VersionInfoNotValid      = enum.auto() # noqa
    BZipped                  = enum.auto() # noqa
    TimeStampInUTC           = enum.auto() # noqa
    IsUninstallerExe         = enum.auto() # noqa
    CallInstructionOptimized = enum.auto() # noqa
    ApplyTouchDateTime       = enum.auto() # noqa
    ChunkEncrypted           = enum.auto() # noqa
    ChunkCompressed          = enum.auto() # noqa
    SolidBreak               = enum.auto() # noqa
    Sign                     = enum.auto() # noqa
    SignOnce                 = enum.auto() # noqa


class SetupSignMode(enum.IntEnum):
    NoSetting  = 0  # noqa
    Yes        = 1  # noqa
    Once       = 2  # noqa
    Check      = 3  # noqa


class SetupDataEntry(InnoStruct):

    def __init__(self, reader: StructReaderBits, version: InnoVersion):
        super().__init__(reader, version)
        self.FirstSlice = reader.u32()
        self.LastSlice = reader.u32()
        if version < (6, 5, 2):
            self.ChunkOffset = reader.u32()
        else:
            self.ChunkOffset = reader.u64()
        if version < (4, 0, 0):
            if self.FirstSlice < 1 or self.LastSlice < 1:
                raise InnoParseError(F'Unexpected slice {self.FirstSlice}:{self.LastSlice}')
        if version >= (4, 0, 1):
            self.Offset = reader.u64()
        if version >= (4, 0, 0):
            self.FileSize = reader.u64()
            self.ChunkSize = reader.u64()
        else:
            self.FileSize = reader.u32()
            self.ChunkSize = reader.u32()

        if version >= (6, 4, 0):
            self.ChecksumType = CheckSumType.SHA256
            self.Checksum = bytes(reader.read(32))
        elif version >= (5, 3, 9):
            self.ChecksumType = CheckSumType.SHA1
            self.Checksum = bytes(reader.read(20))
        elif version >= (4, 2, 0):
            self.ChecksumType = CheckSumType.MD5
            self.Checksum = bytes(reader.read(16))
        elif version >= (4, 0, 1):
            self.ChecksumType = CheckSumType.CRC32
            self.Checksum = bytes(reader.read(4))
        else:
            self.ChecksumType = CheckSumType.Adler32
            self.Checksum = bytes(reader.read(4))

        if version.bits == 16:
            stamp = reader.u32()
            day, time = stamp >> 16, stamp & 0xFFFF
            year = ((day & 0xFE00) >> 0x9) + 1980
            month = (day & 0x01E0) >> 0x5
            mday = day & 0x001F
            hour = (time & 0xF800) >> 0xB
            minute = (time & 0x07E0) >> 0x5
            second = (time & 0x1F) << 1
            if not (1 <= month <= 12 and 1 <= mday <= calendar.monthrange(year, month)[1] and hour < 24
                    and minute < 60 and second <= 60):
                raise InnoParseError(F'Invalid DOS timestamp 0x{stamp:08X}.')
            ts = datetime(year, month, mday, hour, minute, 59 if second == 60 else second)
        else:
            ts = reader.u64() - _FILE_TIME_1970_01_01
            if ts / 10000000 > _FILE_TIME_MAX_SECONDS:
                raise InnoParseError(F'File time {ts + _FILE_TIME_1970_01_01} is beyond the year 9999.')
            ts = datetime.fromtimestamp(ts / 10000000, timezone.utc)

        self.FileTime = ts

        self.FileVersionMs = reader.u32()
        self.FileVersionLs = reader.u32()

        self.Flags = 0

        def flagbit(f):
            self.Flags |= f if reader.read_bit() else 0

        flag_start = reader.tell()
        flagbit(SetupDataEntryFlags.VersionInfoValid)

        if version < (6, 4, 3):
            flagbit(SetupDataEntryFlags.VersionInfoNotValid)
        if version < (4, 0, 1):
            flagbit(SetupDataEntryFlags.BZipped)
        if (4, 0, 10) <= version:
            flagbit(SetupDataEntryFlags.TimeStampInUTC)
        if (4, 1, 0) <= version < (6, 4, 3):
            flagbit(SetupDataEntryFlags.IsUninstallerExe)
        if (4, 1, 8) <= version:
            flagbit(SetupDataEntryFlags.CallInstructionOptimized)
        if (4, 2, 0) <= version < (6, 4, 3):
            flagbit(SetupDataEntryFlags.ApplyTouchDateTime)
        if (4, 2, 2) <= version:
            flagbit(SetupDataEntryFlags.ChunkEncrypted)
        if (4, 2, 5) <= version:
            flagbit(SetupDataEntryFlags.ChunkCompressed)
        if (5, 1, 13) <= version < (6, 4, 3):
            flagbit(SetupDataEntryFlags.SolidBreak)
        if (5, 5, 7) <= version < (6, 3, 0):
            flagbit(SetupDataEntryFlags.Sign)
            flagbit(SetupDataEntryFlags.SignOnce)

        reader.byte_align()

        if (6, 3, 0) <= version < (6, 4, 3):
            if (reader.tell() - flag_start) % 2:
                reader.u8()
            self.SignMode = enum_member(SetupSignMode, reader.u8())
        elif self.Flags & SetupDataEntryFlags.SignOnce:
            self.SignMode = SetupSignMode.Once
        elif self.Flags & SetupDataEntryFlags.Sign:
            self.SignMode = SetupSignMode.Yes
        else:
            self.SignMode = SetupSignMode.NoSetting


class TData(InnoStruct):

    def __init__(self, reader: StructReaderBits, version: InnoVersion):
        super().__init__(reader, version)
        self.DataEntries: list[SetupDataEntry] = []
        while not reader.eof:
            self.DataEntries.append(SetupDataEntry(reader, version))


class InnoParseResult(NamedTuple):
    version: InnoVersion
    files: list[InnoFile]
    warnings: int
    failures: list[str]
    setup_info: TSetup | None

    def ok(self):
        return self.warnings == 0 and not self.failures


def _parse_lzma_properties(data, version: int) -> dict:
    if not data:
        raise InnoParseError('Missing LZMA properties.')
    pv = data[0]
    if version == 1:
        ds = int.from_bytes(data[1:5], 'little')
        pv, lc = divmod(pv, 9)
        pb, lp = divmod(pv, 5)
        if not (lc <= 8 and lp <= 4 and pb <= 4):
            raise InnoParseError(F'Invalid LZMA1 properties {lc=} {lp=} {pb=}.')
        return dict(id=lzma.FILTER_LZMA1, lc=lc, pb=pb, lp=lp, dict_size=ds)
    if pv > 40:
        raise InnoParseError(F'Invalid LZMA2 encoded dictionary size {pv=}')
    ph, pl = divmod(pv, 2)
    return dict(id=lzma.FILTER_LZMA2, dict_size=0xFFFFFFFF if pv == 40 else (pl + 2) << (ph + 11))


def _pe_rcdata_blobs(data):
    """(numeric resource id, or None for a named resource, blob) for every readable RT_RCDATA entry."""
    try:
        pe = pefile.PE(data=bytes(data), fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
    except Exception:
        return
    if not hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
        return
    # pefile gives an entry `directory` or `data` according to DataIsDirectory, which the sample controls.
    for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
        if entry.id != pefile.RESOURCE_TYPE['RT_RCDATA'] or not entry.struct.DataIsDirectory:
            continue
        for sub in entry.directory.entries:
            if not sub.struct.DataIsDirectory:
                continue
            for lang in sub.directory.entries:
                if lang.struct.DataIsDirectory:
                    continue
                try:
                    blob = bytes(pe.get_data(lang.data.struct.OffsetToData, lang.data.struct.Size))
                except Exception:
                    continue
                yield (sub.id if sub.name is None else None), blob


def _synthesize_offset_table(data):
    """Last resort when loader table magic, RCDATA and CRC are all destroyed: anchor on the SetupID string and
    the nearest preceding zlb chunk. A candidate counts only if the MessagesID follows within 96 bytes (rules
    out stray string constants) and the chunk's stored size fits the remaining bytes (rules out stray zlb)."""
    issd = b"Inno Setup Setup Data ("
    messages_id = b"Inno Setup Messages ("
    for m in re.finditer(re.escape(issd) + rb'(\d+\.\d+\.\d+[^)]*)\)', data):
        info_abs = m.start()
        if messages_id not in data[info_abs + 64: info_abs + 96 + len(messages_id)]:
            continue
        if (iv := InnoVersion.Parse(m[0])) is None:
            continue
        chunk_pos = info_abs
        picked = None
        while chunk_pos > 0:
            chunk_pos = data.rfind(InnoArchive.ChunkPrefix, 0, chunk_pos)
            if chunk_pos < 0:
                break
            stored = int.from_bytes(bytes(data[chunk_pos + 4: chunk_pos + 8]), 'little')
            if 0 < stored < len(data) - chunk_pos:
                picked = chunk_pos
                break
        if picked is None:
            continue
        synth = TSetupLdrOffsetTable.__new__(TSetupLdrOffsetTable)
        synth.id = b''
        synth.iv = iv
        synth.revision = 2 if iv >= (6, 5, 0) else (1 if iv >= (5, 1, 5) else 0)
        synth.total_size = len(data) - picked
        synth.exe_offset = picked
        synth.info_abs_offset = info_abs
        synth.data_abs_offset = picked
        synth.base = picked
        synth.info_offset = info_abs - picked
        synth.data_offset = 0
        return synth
    return None


class InnoArchive:
    ChunkPrefix = b'zlb\x1a'

    def __init__(self, data: bytes, max_stream_size: int):
        """`max_stream_size` bounds each decompressed setup metadata stream."""
        self._max_stream_size = max_stream_size
        self._streams: dict[tuple[int, int, int], bytearray] = {}
        # Only the most recent chunk is kept: members of one solid chunk are listed together.
        self._chunk_key: tuple[int, int, int] | None = None
        self._chunk = b''
        if not (meta := TSetupLdrOffsetTable.FindInBinary(data)):
            rcdata = list(_pe_rcdata_blobs(data))
            meta_bytes = next((blob for resource_id, blob in rcdata if resource_id == 11111), None)
            if meta_bytes is not None:
                meta = TSetupLdrOffsetTable.Try(memoryview(meta_bytes))
                if meta is None or not meta.MatchesBinary(data):
                    raise InnoParseError(
                        'Invalid TSetupOffsets PE resource RCDATA/11111: '
                        'table checksum, bounds, or setup-data anchors did not validate')
            else:
                # Protected loaders rename the 11111 resource or wrap the table in a larger named resource,
                # so every plausibly sized RCDATA blob is tried against the CRC and setup-data anchors.
                for _, blob in rcdata:
                    if not (0x20 <= len(blob) <= 8 * 1024 * 1024):
                        continue
                    candidate = TSetupLdrOffsetTable.Try(memoryview(blob))
                    if candidate is not None and candidate.MatchesBinary(data):
                        meta = candidate
                        break
                else:
                    meta = _synthesize_offset_table(data)
                if meta is None:
                    raise InnoParseError(
                        'No setup loader offset table: RCDATA/11111 missing, no RCDATA blob passed the CRC and '
                        'anchor checks, and no SetupID with MessagesID and a preceding zlb chunk was found')

        view = memoryview(data)
        inno = StructReader(view[meta.base:meta.base + meta.total_size])
        inno.seek(meta.data_offset)
        blobs = StructReader(inno.read(meta.info_offset - meta.data_offset))

        header = bytes(inno.read(16))
        if (version := InnoVersion.ParseLegacy(header)) is None:
            header += bytes(inno.read(64 - 16))
            if (version := InnoVersion.Parse(header)) is None and not (version := meta.iv):
                name, _, _rest = header.partition(b'\0')
                raise InnoParseError(F'unable to parse header identifier "{name.hex()}"')

        def _parse(v: InnoVersion):
            nonlocal best_error
            inno.seekset(inno_start)
            try:
                if v.legacy:
                    inno.seekrel(-48)
                r = self._try_parse_as(inno, blobs, v)
            except InnoParseError as e:
                # Every candidate layout is probed; the error of the earliest (closest) candidate is reported.
                if best_error is None:
                    best_error = e
                return InnoParseResult(v, [], 1, [str(e)], None)
            results[v] = r
            return r

        inno_start = inno.tell()
        best_parse = None
        best_score = 0
        best_error = None
        success = False
        results: dict[InnoVersion, InnoParseResult] = {}
        result = None

        VER = _VERSIONS
        AMB = _IS_AMBIGUOUS

        if not version.is_ambiguous():
            index = VER.index(version)
        else:
            index = max((k for k, v in enumerate(VER) if v <= version), default=0)

        lower = index
        upper = index + 1
        while lower > 0 and (
            AMB[VER[lower - 1]]
            or VER[lower - 1].semver == VER[lower].semver
        ):
            lower -= 1

        versions = [version] + VER[lower:upper] + VER[upper:] + VER[:lower]

        for v in versions:
            if success := (result := _parse(v)).ok():
                break
            if not result.failures and (best_parse is None or result.warnings < best_score):
                best_score = result.warnings
                best_parse = result

        if not success:
            if best_parse is not None:
                result = best_parse
            else:
                if not results:
                    raise best_error
                result = min(results.values(), key=lambda result: len(result.failures))

        self.version = version = result.version
        self.setup_info = result.setup_info
        self.files = result.files

    def parse_ifps(self) -> IFPSFile | None:
        if script := self.setup_info.Header.get_script():
            return IFPSFile.Parse(script, None, self.version.unicode)
        return None

    def _try_parse_as(
        self,
        inno: StructReader,
        blobs: StructReader,
        version: InnoVersion,
        max_failures: int = 5
    ):
        streams: list[InnoStream] = []
        files: list[InnoFile] = []

        if version >= (6, 5, 0):
            expected_checksum = inno.u32()
            encryption = SetupEncryptionHeaderV3(inno)
            computed_checksum = zlib.crc32(bytes(encryption)) & 0xFFFFFFFF
            if expected_checksum != computed_checksum:
                raise InnoParseError('Encryption header failed the CRC check.')
            if encryption.Scope == SetupEncryptionScope.Full:
                raise FullEncryptionUnsupported
        else:
            encryption = None

        for _ in range(3):
            header = StreamHeader(inno, version)
            stream = InnoStream(header, inno.tell())
            streams.append(stream)
            to_read = stream.header.StoredSize
            while to_read > 4:
                block = CrcCompressedBlock(inno, min(to_read - 4, 0x1000))
                stream.blocks.append(block)
                to_read -= len(block)

        stream1 = TData.Parse(memoryview(self.read_stream(streams[1])), version)

        for meta in stream1.DataEntries:
            file = InnoFile(blobs, version, meta)
            files.append(file)

        stream0 = TSetup.Parse(memoryview(self.read_stream(streams[0])), version, encryption)
        path_dedup: dict[str, list[SetupFile]] = {}

        for file in files:
            file.compression_method = stream0.Header.CompressionMethod

        for sf in stream0.Files:
            location = sf.Location
            if location == 0xFFFFFFFF or sf.Type != SetupFileType.UserFile or sf.Source:
                continue
            if location >= len(files):
                continue
            files[location].setup = sf
            if not isinstance(sf.Destination, str):
                continue
            path = sf.Destination.replace('\\', '/')
            path_dedup.setdefault(path, []).append(sf)
            files[location].path = path

        for path, infos in list(path_dedup.items()):
            if len(infos) == 1:
                continue
            del path_dedup[path]
            for sf in infos:
                if (condition := sf.Condition.Check) and isinstance(condition, str):
                    condition = re.sub('\\s+', '-', condition)
                    np = F'{condition}/{path}'
                    path_dedup.setdefault(np, []).append(sf)

        for path, infos in path_dedup.items():
            if len(infos) == 1:
                files[infos[0].Location].path = path
                continue
            bycheck = {}
            onefile = None
            for info in infos:
                file = files[info.Location]
                if not file.checksum_type.strong():
                    bycheck.clear()
                    break
                dkey = (file.checksum, file.size)
                if dkey in bycheck:
                    file.dupe = True
                    continue
                bycheck[dkey] = info
                onefile = file
            if bycheck:
                if len(bycheck) == 1:
                    onefile.path = path
                    continue
                infos = list(bycheck.values())
            for k, info in enumerate(infos):
                files[info.Location].path = F'{path}[{k}]'

        _width = len(str(len(files)))

        for k, file in enumerate(files):
            if file.dupe:
                continue
            if not file.path:
                file.path = F'raw/FileData{k:0{_width}d}'

        warnings = sum(1 for file in files if file.setup is None)
        failures = []
        for file in files:
            if len(failures) >= max_failures:
                break
            if file.size > 0 and file.setup is None:
                failures.append(F'file {file.path} had no associated metadata')

        return InnoParseResult(version, files, warnings, failures, stream0)

    def read_stream(self, stream: InnoStream):
        """Decompress a setup metadata stream. Version candidates that share a stream layout share the cached
        output, so an oversized stream is decompressed (up to the bound) only once."""
        key = (stream.offset, stream.compression, stream.header.StoredSize)
        if (result := self._streams.get(key)) is None:
            result = self._streams[key] = self._decompress_stream(stream)
        if len(result) > self._max_stream_size:
            raise InnoParseError(F'Setup metadata stream exceeds {self._max_stream_size} bytes')
        return result

    def _decompress_stream(self, stream: InnoStream) -> bytearray:
        result = bytearray()
        limit = self._max_stream_size + 1
        it = iter(stream.blocks)
        if stream.compression == StreamCompressionMethod.Store:
            for block in it:
                result.extend(block.BlockData)
                if len(result) >= limit:
                    break
            return result
        if stream.compression == StreamCompressionMethod.LZMA1:
            if not stream.blocks:
                raise InnoParseError('LZMA setup stream holds no blocks.')
            first = next(it).BlockData
            prop, first = first[:5], first[5:]
            filters = [_parse_lzma_properties(prop, 1)]
            try:
                dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters)
                result.extend(dec.decompress(first, max_length=limit))
            except Exception as error:
                raise InnoParseError(F'LZMA setup stream at 0x{stream.offset:X} could not be decompressed: {error}') from error
        else:
            dec = zlib.decompressobj()
        for block in it:
            if len(result) >= limit:
                break
            remaining = limit - len(result)
            try:
                if stream.compression == StreamCompressionMethod.Flate:
                    result.extend(dec.decompress(block.BlockData, remaining))
                else:
                    result.extend(dec.decompress(block.BlockData, max_length=remaining))
            except Exception as error:
                raise InnoParseError(F'Setup stream at 0x{stream.offset:X} could not be decompressed: {error}') from error
        return result

    def read_chunk(self, file: InnoFile, max_output_size: int):
        """Decompress the chunk holding `file`, stopping after `max_output_size` bytes of output."""
        reader = file.reader
        offset = file.chunk_offset
        length = file.chunk_length
        method = file.compression

        reader.seek(offset)
        prefix = reader.read(4)

        if prefix != self.ChunkPrefix:
            raise InnoParseError(F'Error reading chunk at offset 0x{offset:X}; invalid magic {bytes(prefix).hex()}.')

        data = reader.read_exactly(length)
        limit = max_output_size + 1

        if method == CompressionMethod.LZMA1:
            filters = [_parse_lzma_properties(data[0:5], 1)]
            payload = data[5:]
        elif method == CompressionMethod.LZMA2:
            filters = [_parse_lzma_properties(data[0:1], 2)]
            payload = data[1:]
        try:
            if method in (CompressionMethod.LZMA1, CompressionMethod.LZMA2):
                return lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters).decompress(payload, max_length=limit)
            if method == CompressionMethod.BZip2:
                return bz2.BZ2Decompressor().decompress(data, max_length=limit)
            if method == CompressionMethod.Flate:
                dec = zlib.decompressobj()
                chunk = dec.decompress(data, limit)
                if not dec.unconsumed_tail:
                    chunk += dec.flush()
                return chunk
        except Exception as error:
            raise InnoParseError(F'{method.name} chunk at offset 0x{offset:X} could not be decompressed: {error}') from error
        return data

    def read_file_and_check(self, file: InnoFile, max_output_size: int):
        """Contents of one file record; `max_output_size` must cover every file sharing its chunk."""
        chunk_key = (file.chunk_offset, file.chunk_length, max_output_size)
        if chunk_key != self._chunk_key:
            self._chunk_key = None
            self._chunk = self.read_chunk(file, max_output_size)
            self._chunk_key = chunk_key

        view = memoryview(self._chunk)
        file_end = file.offset + file.size
        if file_end > len(view):
            raise InnoParseError(
                F'File {file.path!r} spans chunk offsets 0x{file.offset:X}-0x{file_end:X}, '
                F'but the decompressed chunk is only 0x{len(view):X} bytes.')
        data = view[file.offset:file_end]

        if file.filtered:
            if file.version >= (5, 2, 0):
                data = self._filter_new(data, flip_high_byte=(file.version >= (5, 3, 9)))
            else:
                data = self._filter_old(data)

        if (cs := file.check(data)) is not None and cs != file.checksum:
            raise InnoParseError(F'checksum error; computed:{cs.hex().upper()} expected:{file.checksum.hex().upper()}')

        return data

    def _filter_new(self, data, flip_high_byte=False):
        block_size = 0x10000
        out = bytearray(data)
        i = 0
        while len(data) - i >= 5:
            c = out[i]
            block_size_left = block_size - (i % block_size)
            i += 1
            if (c == 0xE8 or c == 0xE9) and block_size_left >= 5:
                address = out[i:i + 4]
                i += 4
                if address[3] == 0 or address[3] == 0xFF:
                    rel = address[0] | address[1] << 8 | address[2] << 16
                    rel -= i & 0xFFFFFF
                    out[i - 4] = rel & 0xFF
                    out[i - 3] = (rel >> 8) & 0xFF
                    out[i - 2] = (rel >> 16) & 0xFF
                    if flip_high_byte and (rel & 0x800000) != 0:
                        out[i - 1] = (~out[i - 1]) & 0xFF
        return out

    @staticmethod
    def _filter_old(data):
        data = bytearray(data)
        addr_bytes_left = 0
        addr = 0
        for i, c in enumerate(data):
            if addr_bytes_left == 0:
                if c == 0xE8 or c == 0xE9:
                    # 相对跳转按当前字节位置还原（innoextract inno_exe_decoder_4108：偏移自 5 起逐字节递增）。
                    addr = -(i + 5) & 0xFFFFFFFF
                    addr_bytes_left = 4
            else:
                addr = (addr + c) & 0xFFFFFFFF
                c = addr & 0xFF
                addr = addr >> 8
                addr_bytes_left -= 1
            data[i] = c
        return data
