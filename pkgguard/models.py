from dataclasses import dataclass


@dataclass
class Finding:
    rule: str
    severity: int  # 1-10
    file: str
    line: int
    detail: str