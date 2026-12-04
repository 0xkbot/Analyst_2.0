# 成员记录 kind 闭集：函数 worker 内的成员解析器与 engine 侧成员投影共享；members.py 导入 runtime.state，解析器不能经它取常量。
MEMBER_KIND_FILE = "file"
MEMBER_KIND_DIRECTORY = "directory"
MEMBER_KIND_SYMBOLIC_LINK = "symbolic_link"
MEMBER_KIND_HARD_LINK = "hard_link"
MEMBER_KIND_ALTERNATE_DATA_STREAM = "alternate_data_stream"
MEMBER_KIND_CONTROL_SCRIPT = "control_script"
MEMBER_KIND_OTHER = "other"

# 抽取器写、文档预览读的 VBA stomping 比较结局；放在这里免得 host 为两个常量加载 oletools。
VBA_STOMPING_CONSISTENT = "consistent"
VBA_STOMPING_MISMATCH = "mismatch"
