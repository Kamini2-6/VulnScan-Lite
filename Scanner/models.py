from dataclasses import dataclass, asdict


@dataclass
class Check:
    module: str          # headers | ssl | cms
    name: str
    passed: bool
    points: int          # score change, e.g. +10 / -10
    detail: str = ""
    fix: str = ""        # "How to fix" snippet, filled only on failures

    def to_dict(self):
        return asdict(self)