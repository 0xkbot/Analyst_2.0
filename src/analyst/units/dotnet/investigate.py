from analyst.core.contract import Diagnostic, StageId
from analyst.core.runtime.react_unit import ReactAnalysisUnit
from analyst.units.dotnet import preview_member as member_preview
from analyst.units.dotnet.tools import DOTNET_TOOLS
from analyst.units.file_info import parse_file_info

_DOTNET_REACT_TYPE = "dotnet"
_PARSE_FUNCTION = "analyst.units.dotnet.cli_format:parse_dotnet_infos"
# PEInfos 展开键与 DotnetInfos 托管键；任一已在 file_view 即本格式基础数据已取得。
_BASIC_INFO_KEYS = frozenset({"base_address", "sections", "entry_points", "imports", "exports", "resources", "overlay",
                              "language", "assembly", "managed_entry_point", "managed_resources"})

class DotnetInvestigateUnit(ReactAnalysisUnit):
    unit_id = "dotnet.investigate"
    react_type = _DOTNET_REACT_TYPE
    # 中文译文：你分析托管 .NET 程序集。
    domain_role = "You analyze a managed .NET assembly."
    tools = DOTNET_TOOLS
    preview_member = staticmethod(member_preview.preview_dotnet_member)

    @staticmethod
    async def parse_dotnet_file_info(stage_id: StageId) -> list[Diagnostic]:
        return await parse_file_info(stage_id, _PARSE_FUNCTION, _BASIC_INFO_KEYS)


    async def build_first_turn(self) -> dict:
        return await member_preview.build_dotnet_first_turn(self.task_id)
