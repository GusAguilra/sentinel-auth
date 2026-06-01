CYAN = '\033[96m'
YELLOW = '\033[93m'
RED = '\033[91m'
BOLD = '\033[1m'
CLEAR = '\033[0m'

SEVERITY_STYLES = {
    'CRITICAL': f'{BOLD}{RED}',
    'HIGH': f'{BOLD}{YELLOW}',
    'MEDIUM': f'{BOLD}{CYAN}',
}

SEVERITY_LABELS = {
    'CRITICAL': 'CRITICAL',
    'HIGH': 'HIGH',
    'MEDIUM': 'MEDIUM',
}


class ConsoleAlert:
    @staticmethod
    def send(alert: dict) -> None:
        sev = alert.get('severity', 'INFO')
        style = SEVERITY_STYLES.get(sev, '')
        label = SEVERITY_LABELS.get(sev, sev)
        atype = alert.get('type', 'ALERT')
        ip = alert.get('ip', '?')
        attempts = alert.get('attempts')
        threshold = alert.get('threshold')
        events = alert.get('events')
        details = alert.get('details')

        users = alert.get('users')
        methods = alert.get('methods')

        print()
        print(f"  {style}⚠  [{label}] {atype}{CLEAR}")
        print(f"     {BOLD}Source:{CLEAR} {ip}")
        if users:
            print(f"     {BOLD}Users:{CLEAR} {users}")
        if methods:
            print(f"     {BOLD}Methods:{CLEAR} {methods}")
        if attempts is not None:
            print(f"     {BOLD}Attempts:{CLEAR} {attempts}")
        if threshold is not None:
            print(f"     {BOLD}Threshold:{CLEAR} {threshold}")
        if events is not None:
            print(f"     {BOLD}Events:{CLEAR} {events}")
        if details:
            print(f"     {BOLD}Details:{CLEAR} {details}")
        print()
