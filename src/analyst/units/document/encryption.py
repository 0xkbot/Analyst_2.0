import os
import tempfile
from pathlib import Path

import pikepdf
from oletools import crypto

from analyst.core.classify.identification import FAMILY_PDF

# 函数 worker 直接导入本模块；unit.py 头部导入 runtime.state 会经 sessions 拉起 registry，在函数 worker 里构成循环导入。


def decrypt_with_default_passwords(content_path: str, family: str, target_path: str) -> dict[str, object]:  # Result：True 时明文存在与否由 target_path 表达，False 表示解析库读不出文档结构
    target_dir = str(Path(target_path).parent)
    if family != FAMILY_PDF:
        # crypto.decrypt 自己按 DEFAULT_PASSWORDS 逐个尝试，并在同目录生成明文临时文件。
        try:
            temporary_path = crypto.decrypt(content_path, dir=target_dir)
        except Exception:
            # oletools 对畸形样本抛出的异常种类不定，都是该库的已知失败面。
            return {"status": False}
        if temporary_path is None:
            return {"status": True}
        os.replace(temporary_path, target_path)
        return {"status": True}
    for password in crypto.DEFAULT_PASSWORDS:
        try:
            opened_pdf = pikepdf.open(content_path, password=password)
        except pikepdf.PasswordError:
            continue
        except Exception:
            # pikepdf / qpdf 对畸形样本抛出的异常种类不定，都是该库的已知失败面。
            return {"status": False}
        descriptor, temporary_path = tempfile.mkstemp(dir=target_dir)
        os.close(descriptor)
        try:
            # save 默认去掉原有加密；完整写完才替换目标。
            with opened_pdf:
                opened_pdf.save(temporary_path)
        except Exception:
            os.remove(temporary_path)
            return {"status": False}
        os.replace(temporary_path, target_path)
        return {"status": True}
    return {"status": True}
