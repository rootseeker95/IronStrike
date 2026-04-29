"""Standardized console output for IronStrike modules."""

from colorama import Fore, Style


def print_status(tag: str, message: str, color=Fore.CYAN):
    print(f"{color}[{tag}]{Style.RESET_ALL} {message}")


def print_success(tag: str, message: str):
    print(f"{Fore.GREEN}[{tag}]{Style.RESET_ALL} {message}")


def print_error(tag: str, message: str):
    print(f"{Fore.RED}[{tag}]{Style.RESET_ALL} {message}")


def print_warning(tag: str, message: str):
    print(f"{Fore.YELLOW}[{tag}]{Style.RESET_ALL} {message}")


def print_info(tag: str, message: str):
    print(f"{Fore.CYAN}[{tag}]{Style.RESET_ALL} {message}")


def print_found(tag: str, message: str):
    print(f"{Fore.GREEN}[{tag}]{Style.RESET_ALL} {message}")


def print_header(title: str):
    print(f"\n{Fore.CYAN}{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}{Style.RESET_ALL}\n")


print_section_header = print_header
