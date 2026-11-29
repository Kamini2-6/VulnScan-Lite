import json
import sys
from scanner.engine import scan

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python scan_cli.py <url>")
    print(json.dumps(scan(sys.argv[1]), indent=2))