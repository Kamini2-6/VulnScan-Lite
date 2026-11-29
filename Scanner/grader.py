BASE = 50
GRADES = [(95, "A+"), (90, "A"), (85, "A-"), (80, "B+"), (75, "B"),
          (70, "B-"), (65, "C+"), (60, "C"), (50, "D"), (0, "F")]


def grade(checks) -> dict:
    score = max(0, min(100, BASE + sum(c.points for c in checks)))
    letter = next(g for threshold, g in GRADES if score >= threshold)
    return {
        "score": score,
        "grade": letter,
        "passed": [c.to_dict() for c in checks if c.passed],
        "failed": [c.to_dict() for c in checks if not c.passed],
    }