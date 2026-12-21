from rich.console import Console
from rich.table import Table

class ConsoleReporter:
    @staticmethod
    def print_findings(findings):
        console = Console()
        if not findings:
            console.print("[green]No exploitation indicators found.[/green]")
            return
        
        table = Table(title="Exploitation Indicators Detected")
        table.add_column("Line", style="cyan")
        table.add_column("Threat", style="red")
        table.add_column("Evidence", style="white")

        for f in findings:
            table.add_row(str(f['line']), f['event'], f['raw'][:80] + "...")
        
        console.print(table)

    @staticmethod
    def print_scan_results(results):
        console = Console()
        table = Table(title="Asset Exposure Report")
        table.add_column("IP Address")
        table.add_column("Port")
        table.add_column("Service")
        table.add_column("Status", style="bold red")

        for r in results:
            table.add_row(r['ip'], str(r['port']), r['service'], r['status'])
        
        console.print(table)