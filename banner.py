"""IronStrike ASCII banner."""

from colorama import Fore, Style


IRONSTRIKE_VERSION = "2.1.4"


def _build_banner() -> str:
    R = Fore.RED
    B = Style.BRIGHT
    X = Style.RESET_ALL
    IW = 62  # inner frame width

    def row(content: str, color: str, center: bool = False) -> str:
        if center:
            inner = content.center(IW)
        else:
            inner = f"  {content}".ljust(IW)[:IW]
        return f"{R}║{color}{inner}{X}{R}║\n"

    blank = f"{R}║{' ' * IW}║\n"
    top   = f"{R}╔{'═' * IW}╗\n"
    sep   = f"{R}╠{'═' * IW}╣\n"
    bot   = f"{R}╚{'═' * IW}╝\n{X}"

    iron = [
        "'####:'########:::'#######::'##::: ##:                   ",
        ". ##:: ##.... ##:'##.... ##: ###:: ##:                   ",
        ": ##:: ##:::: ##: ##:::: ##: ####: ##:                   ",
        ": ##:: ########:: ##:::: ##: ## ## ##:                   ",
        ": ##:: ##.. ##::: ##:::: ##: ##. ####:                   ",
        ": ##:: ##::. ##:: ##:::: ##: ##:. ###:                   ",
        "'####: ##:::. ##:. #######:: ##::. ##:                   ",
        "....::..:::::..:::.......:::..::::..::                   ",
    ]
    strike = [
        ":'######::'########:'########::'####:'##:::'##:'########:",
        "'##... ##:... ##..:: ##.... ##:. ##:: ##::'##:: ##.....::",
        " ##:::..::::: ##:::: ##:::: ##:: ##:: ##:'##::: ##:::::::",
        ". ######::::: ##:::: ########::: ##:: #####:::: ######:::",
        ":..... ##:::: ##:::: ##.. ##:::: ##:: ##. ##::: ##...::::",
        "'##::: ##:::: ##:::: ##::. ##::: ##:: ##:. ##:: ##:::::::",
        ". ######::::: ##:::: ##:::. ##:'####: ##::. ##: ########:",
        ":......::::::..:::::..:::::..::....::..::::..::........::",
    ]

    parts = [top, blank]
    for line in iron:
        parts.append(row(line, Fore.RED + B))
    for line in strike:
        parts.append(row(line, Fore.YELLOW + B))
    parts += [
        blank, sep, blank,
        row("Advanced Penetration Testing & Reconnaissance", Fore.CYAN + B,  center=True),
        row(f"Version {IRONSTRIKE_VERSION}",                 Fore.WHITE,      center=True),
        row("Author: Mohammad Ehab Salama",                  Fore.YELLOW,     center=True),
        blank, bot,
    ]
    return "".join(parts)


BANNER = _build_banner()
