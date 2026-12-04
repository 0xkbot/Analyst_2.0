from pathlib import Path

from qt_vendor import extract_compiled_resources

# 本单元的展开额度：资源条目数、单条与全部展开字节；与安装器展开同一量级。
_QT_RESOURCE_LIMITS = {"max_members": 10_000, "max_member_bytes": 512 * 1024 ** 2, "max_total_bytes": 1024 ** 3}


def extract_qt_resource_files(content_path: str, output_dir: str) -> dict:  # QtCompiledResources，data 换成 data_path
    # 函数帧是 JSON，条目字节按序号落在 output_dir，由 engine 侧移到分配好的物化路径。
    extraction = extract_compiled_resources(Path(content_path).read_bytes(), _QT_RESOURCE_LIMITS)
    for index, resource in enumerate(extraction["resources"]):
        if "data" in resource:
            data_path = Path(output_dir) / str(index)
            data_path.write_bytes(resource.pop("data"))
            resource["data_path"] = str(data_path)
    return extraction
