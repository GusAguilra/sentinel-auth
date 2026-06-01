CLEAR = '\033[0m'
BOLD = '\033[1m'
DIM = '\033[2m'
RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
CYAN = '\033[96m'
WHITE = '\033[97m'


def info(msg: str) -> None:
    print(f"{CYAN}[INFO]{CLEAR} {msg}")


def warn(msg: str) -> None:
    print(f"{YELLOW}[WARN]{CLEAR} {msg}")


def error(msg: str) -> None:
    print(f"{RED}[ERROR]{CLEAR} {msg}")


def action(msg: str) -> None:
    print(f"{BOLD}[ACTION]{CLEAR} {msg}")


def ok(msg: str) -> None:
    print(f"{GREEN}[OK]{CLEAR} {msg}")
