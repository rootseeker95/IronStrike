"""IronStrike — Advanced Penetration Testing & Reconnaissance Tool."""

import argparse
import cmd
import io
import os
import shutil
import sys
import time
from datetime import datetime
from pathlib import Path

# Ensure stdout handles Unicode on Windows
if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

from colorama import init as colorama_init, Fore, Style
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from banner import BANNER, IRONSTRIKE_VERSION
from config import get_default_config, validate_config, parse_ports
from dispatcher import dispatch, MODULE_MAP, MODULE_INFO
from utils.apikeys import get_nvd_api_key, save_nvd_api_key
from utils.validators import normalize_target
from utils.output import print_success, print_error, print_warning, print_info

colorama_init(autoreset=False)
console = Console()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(BASE_DIR, "reports")


def check_nmap() -> bool:
    return shutil.which("nmap") is not None


class IronStrikeShell(cmd.Cmd):
    intro = BANNER + f"\n{Fore.CYAN}  Welcome to IronStrike v{IRONSTRIKE_VERSION} — type 'help' or 'examples' to begin.{Style.RESET_ALL}\n"

    def __init__(self):
        super().__init__()
        self.config = get_default_config()
        self.reports_dir = REPORTS_DIR

        if not check_nmap():
            print_warning("WARN", "nmap not found in PATH. Modules 'portscan' and 'servicedetect' require nmap.")

        nvd_key = get_nvd_api_key()
        if nvd_key:
            self.config["nvd_api_key"] = nvd_key
            print_success("API", "NVD API key loaded.")
        else:
            print_warning("API", "No NVD API key configured. Run 'setup' to add one (vulnscan will be rate-limited).")

    @property
    def prompt(self):
        if self.config["target"]:
            t = self.config["target"]
            display = (t[:30] + "...") if len(t) > 30 else t
            return f"{Fore.RED}IronStrike{Fore.WHITE}@{Fore.CYAN}{display}{Fore.WHITE}> {Style.RESET_ALL}"
        return f"{Fore.RED}IronStrike{Fore.WHITE}> {Style.RESET_ALL}"

    def do_setup(self, line):
        try:
            console.print(Panel(
                "[cyan]IronStrike First-Time Setup[/cyan]\n\n"
                "The VulnScan module uses the NVD (National Vulnerability Database) API.\n"
                "A free API key increases your rate limit from 5 to 50 requests per 30 seconds.\n\n"
                "[yellow]Get your free key at:[/yellow] https://nvd.nist.gov/developers/request-an-api-key\n\n"
                "You can also set the environment variable IRONSTRIKE_NVD_API_KEY instead.",
                title="Setup", border_style="cyan"
            ))

            key = input(f"{Fore.CYAN}Enter NVD API key (or press Enter to skip): {Style.RESET_ALL}").strip()
            if key:
                if save_nvd_api_key(key):
                    self.config["nvd_api_key"] = key
                    print_success("SETUP", "NVD API key saved to ~/.ironstrike/config.json")
                else:
                    print_error("SETUP", "Failed to save API key.")
            else:
                print_info("SETUP", "Skipped NVD API key setup.")

            if check_nmap():
                print_success("SETUP", "nmap found in PATH.")
            else:
                print_warning("SETUP", "nmap NOT found. Install it for portscan/servicedetect modules.")

            exploitdb_path = os.path.join(BASE_DIR, "wordlists", "exploitdb", "files_exploits.csv")
            if os.path.exists(exploitdb_path):
                print_success("SETUP", "Exploit-DB CSV index found.")
            else:
                print_warning("SETUP", "Exploit-DB CSV not found. Run 'python setup_ironstrike.py' to download it.")

        except Exception as e:
            print_error("SETUP", str(e))

    def do_set(self, line):
        try:
            parts = line.strip().split(None, 1)
            if len(parts) < 2:
                print_error("SET", "Usage: set <parameter> <value>")
                return

            key, value = parts[0].lower(), parts[1]

            if key == "target":
                self.config["target"] = normalize_target(value)
                print_success("SET", f"target → {self.config['target']}")

            elif key == "ports":
                self.config["ports"] = parse_ports(value)
                print_success("SET", f"ports → [{len(self.config['ports'])} ports]")

            elif key == "threads":
                val = int(value)
                if not (1 <= val <= 100):
                    print_error("SET", "threads must be between 1 and 100")
                    return
                self.config["threads"] = val
                print_success("SET", f"threads → {val}")

            elif key == "timeout":
                val = int(value)
                if not (1 <= val <= 60):
                    print_error("SET", "timeout must be between 1 and 60")
                    return
                self.config["timeout"] = val
                print_success("SET", f"timeout → {val}")

            elif key == "rate":
                val = int(value)
                if not (1 <= val <= 1000):
                    print_error("SET", "rate must be between 1 and 1000")
                    return
                self.config["rate_limit"] = val
                print_success("SET", f"rate_limit → {val}")

            elif key == "depth":
                val = int(value)
                if not (1 <= val <= 10):
                    print_error("SET", "depth must be between 1 and 10")
                    return
                self.config["max_depth"] = val
                print_success("SET", f"max_depth → {val}")

            elif key == "mode":
                if value not in ("stealth", "normal", "aggressive"):
                    print_error("SET", "mode must be 'stealth', 'normal', or 'aggressive'")
                    return
                self.config["scan_mode"] = value
                print_success("SET", f"scan_mode → {value}")

            elif key == "sudo":
                self.config["nmap_sudo"] = value.lower() in ("true", "1", "yes", "on")
                print_success("SET", f"nmap_sudo → {self.config['nmap_sudo']}")

            elif key == "nmapargs":
                self.config["nmap_args"] = value
                print_success("SET", f"nmap_args → {value}")

            else:
                print_error("SET", f"Unknown parameter: {key}")
                print_info("SET", "Available: target, ports, threads, timeout, rate, depth, mode, sudo, nmapargs")

        except ValueError as e:
            print_error("SET", f"Invalid value: {e}")
        except Exception as e:
            print_error("SET", str(e))

    def do_show(self, line):
        try:
            what = line.strip().lower()

            if what == "config":
                table = Table(title="IronStrike Configuration", box=box.ROUNDED)
                table.add_column("Parameter", style="cyan", no_wrap=True)
                table.add_column("Value", style="white")

                for key, val in self.config.items():
                    if key == "ports":
                        display = f"[{len(val)} ports]"
                    elif val is None:
                        display = "[dim](not set)[/dim]"
                    elif isinstance(val, bool):
                        display = str(val)
                    else:
                        display = str(val)
                    table.add_row(key, display)

                console.print(table)

            elif what == "modules":
                table = Table(title="IronStrike Modules", box=box.ROUNDED)
                table.add_column("Module", style="cyan", no_wrap=True)
                table.add_column("Description", style="white")
                table.add_column("Category", style="yellow")

                for name, desc, cat in MODULE_INFO:
                    table.add_row(name, desc, cat)

                console.print(table)

            else:
                print_error("SHOW", "Usage: show config | show modules")

        except Exception as e:
            print_error("SHOW", str(e))

    def do_run(self, line):
        try:
            module_name = line.strip().lower()
            if not module_name:
                print_error("RUN", "Usage: run <module_name>")
                print_info("RUN", f"Available: {', '.join(sorted(MODULE_MAP.keys()))}")
                return

            valid, err = validate_config(self.config)
            if not valid:
                print_error("RUN", err)
                return

            os.makedirs(self.reports_dir, exist_ok=True)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

            console.print(Panel(
                f"[cyan]Module:[/cyan]    {module_name}\n"
                f"[cyan]Target:[/cyan]    {self.config['target']}\n"
                f"[cyan]Timestamp:[/cyan] {timestamp}\n"
                f"[cyan]Mode:[/cyan]      {self.config['scan_mode']}",
                title="Scan Starting", border_style="green"
            ))

            start = time.time()
            dispatch(module_name, self.config, self.reports_dir, timestamp)
            elapsed = time.time() - start

            print_info("DONE", f"Scan completed in {elapsed:.2f}s")

        except Exception as e:
            print_error("RUN", str(e))

    def do_chain(self, line):
        try:
            raw = line.strip().replace(",", " ")
            modules = raw.split()
            if not modules:
                print_error("CHAIN", "Usage: chain <module1> <module2> ...")
                return

            valid, err = validate_config(self.config)
            if not valid:
                print_error("CHAIN", err)
                return

            os.makedirs(self.reports_dir, exist_ok=True)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

            results = {}
            for mod in modules:
                mod = mod.strip().lower()
                if not mod:
                    continue
                print_info("CHAIN", f"Running {mod}...")
                success = dispatch(mod, self.config, self.reports_dir, timestamp)
                results[mod] = success
                if not success:
                    print_warning("CHAIN", f"{mod} failed — stopping chain.")
                    break

            table = Table(title="Chain Summary", box=box.ROUNDED)
            table.add_column("Module", style="cyan")
            table.add_column("Status")
            for mod, ok in results.items():
                status = "[green]✓[/green]" if ok else "[red]✗[/red]"
                table.add_row(mod, status)
            console.print(table)

        except Exception as e:
            print_error("CHAIN", str(e))

    def do_runall(self, line):
        try:
            if not self.config.get("target"):
                print_error("RUNALL", "No target set. Use: set target <url>")
                return

            valid, err = validate_config(self.config)
            if not valid:
                print_error("RUNALL", err)
                return

            os.makedirs(self.reports_dir, exist_ok=True)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

            run_order = [name for name, _desc, _cat in MODULE_INFO]

            results = {}
            total = len(run_order)
            for i, mod in enumerate(run_order, 1):
                console.print(f"[cyan][{i}/{total}][/cyan] Running [bold]{mod}[/bold]...")
                success = dispatch(mod, self.config, self.reports_dir, timestamp)
                results[mod] = success
                status_str = "[green]done[/green]" if success else "[red]failed[/red]"
                console.print(f"       {status_str}")

            passed = sum(1 for ok in results.values() if ok)
            table = Table(title="Full Scan Summary", box=box.ROUNDED)
            table.add_column("Module", style="cyan", no_wrap=True)
            table.add_column("Status", no_wrap=True)
            table.add_column("Description", style="dim")

            desc_map = {name: desc for name, desc, _ in MODULE_INFO}
            for mod, ok in results.items():
                status = "[green]✓  Pass[/green]" if ok else "[red]✗  Fail[/red]"
                table.add_row(mod, status, desc_map.get(mod, ""))

            console.print(table)
            color = "green" if passed == total else "yellow" if passed > 0 else "red"
            console.print(f"[{color}]{passed}/{total} modules completed successfully.[/{color}]")

        except Exception as e:
            print_error("RUNALL", str(e))

    def do_report(self, line):
        try:
            if not self.config.get("target"):
                print_error("REPORT", "No target set. Use: set target <url>")
                return

            from utils.validators import extract_domain
            from generate_report import generate_html_report

            domain = extract_domain(self.config["target"])
            console.print(f"[cyan]Generating report for:[/cyan] {domain}")

            path = generate_html_report(self.reports_dir, domain)
            print_success("REPORT", f"Saved: {path}")

            if os.name == "nt":
                answer = input("Open report in browser? [y/N]: ").strip().lower()
                if answer == "y":
                    os.startfile(path)
            else:
                print_info("REPORT", f"Open with: xdg-open {path}  (Linux) or open {path}  (macOS)")

        except Exception as e:
            print_error("REPORT", str(e))

    def do_help(self, line):
        try:
            table = Table(title="IronStrike Commands", box=box.ROUNDED)
            table.add_column("Command", style="cyan", no_wrap=True)
            table.add_column("Description", style="white")

            commands = [
                ("setup",                  "First-time setup (NVD API key, dependency checks)"),
                ("set <key> <value>",      "Set a config parameter (target, ports, threads, timeout, etc.)"),
                ("show config",            "Display current configuration"),
                ("show modules",           "List all available scan modules"),
                ("run <module>",           "Run a single scan module"),
                ("chain <m1> <m2> ...",    "Run multiple modules in sequence (stops on failure)"),
                ("runall",                 "Run all 12 modules in optimal order"),
                ("report",                 "Generate HTML report from scan results"),
                ("examples",               "Show usage examples"),
                ("clear",                  "Clear the terminal screen"),
                ("exit / quit",            "Exit IronStrike"),
            ]
            for cmd_name, desc in commands:
                table.add_row(cmd_name, desc)

            console.print(table)

        except Exception as e:
            print_error("HELP", str(e))

    def do_examples(self, line):
        try:
            examples = """
[cyan]Basic Reconnaissance:[/cyan]
  set target example.com
  run portscan
  run subdomain

[cyan]Full Scan:[/cyan]
  set target example.com
  set ports 1-65535
  set mode aggressive
  runall

[cyan]Stealth Scan (SYN requires sudo):[/cyan]
  set target example.com
  set mode stealth
  set sudo true
  run portscan

[cyan]Vulnerability Scan:[/cyan]
  set target example.com
  run servicedetect
  run vulnscan

[cyan]CLI Mode (non-interactive):[/cyan]
  python ironstrike.py --portscan example.com
  python ironstrike.py --vulnscan example.com --mode aggressive

[cyan]First-time Setup:[/cyan]
  setup
  python setup_ironstrike.py
"""
            console.print(Panel(examples.strip(), title="Usage Examples", border_style="cyan"))

        except Exception as e:
            print_error("EXAMPLES", str(e))

    def do_exit(self, line):
        print(f"\n{Fore.YELLOW}Goodbye! Stay sharp. 🔥{Style.RESET_ALL}\n")
        return True

    def do_quit(self, line):
        return self.do_exit(line)

    def do_clear(self, line):
        try:
            os.system("cls" if os.name == "nt" else "clear")
        except Exception:
            pass

    def default(self, line):
        print_error("CMD", f"Unknown command: {line}. Type 'help' for available commands.")

    def emptyline(self):
        pass


def main():
    os.makedirs(REPORTS_DIR, exist_ok=True)

    parser = argparse.ArgumentParser(
        description=f"IronStrike v{IRONSTRIKE_VERSION} — Advanced Penetration Testing & Reconnaissance",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    for name, desc, _ in MODULE_INFO:
        parser.add_argument(f"--{name}", metavar="TARGET", help=desc)

    parser.add_argument("--target", "-t", type=str, default=None, help="Target URL/domain/IP")
    parser.add_argument("--threads", type=int, default=20, help="Number of threads (default: 20)")
    parser.add_argument("--timeout", type=int, default=5, help="Timeout in seconds (default: 5)")
    parser.add_argument("--ports", type=str, default=None, help="Ports to scan (e.g., 1-1024 or 80,443)")
    parser.add_argument("--mode", choices=["stealth", "normal", "aggressive"], default="normal")
    parser.add_argument("--sudo", action="store_true", help="Run nmap with sudo (enables SYN scan)")
    parser.add_argument("--output", "-o", type=str, default=None, help="Output directory for reports")
    parser.add_argument("--runall", action="store_true", help="Run all modules against --target")

    args = parser.parse_args()

    reports_dir = args.output if args.output else REPORTS_DIR

    targets = {}
    for name, _, _ in MODULE_INFO:
        val = getattr(args, name, None)
        if val:
            targets[name] = val

    if args.runall and args.target:
        for name, _, _ in MODULE_INFO:
            targets[name] = args.target

    if not targets:
        try:
            shell = IronStrikeShell()
            if args.target:
                from utils.validators import normalize_target
                shell.config["target"] = normalize_target(args.target)
                if args.ports:
                    shell.config["ports"] = parse_ports(args.ports)
                shell.config["threads"] = args.threads
                shell.config["timeout"] = args.timeout
                shell.config["scan_mode"] = args.mode
                shell.config["nmap_sudo"] = args.sudo
            shell.cmdloop()
        except KeyboardInterrupt:
            console.print(f"\n[yellow]Exiting IronStrike...[/yellow]")
        return

    print(BANNER)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    nvd_key = get_nvd_api_key()
    for module_name, target in targets.items():
        config = get_default_config()
        config["target"] = target if target.startswith(("http://", "https://")) else f"http://{target}"
        config["threads"] = args.threads
        config["timeout"] = args.timeout
        config["scan_mode"] = args.mode
        config["nmap_sudo"] = args.sudo
        if args.ports:
            config["ports"] = parse_ports(args.ports)
        if nvd_key:
            config["nvd_api_key"] = nvd_key

        dispatch(module_name, config, reports_dir, timestamp)


if __name__ == "__main__":
    main()
