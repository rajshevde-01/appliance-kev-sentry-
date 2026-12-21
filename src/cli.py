import click
import yaml
from src.core import KEVAnalyzer, ExposureScanner
from src.reporter import ConsoleReporter

@click.group()
def main():
    """Appliance KEV Sentry: SOC Triage Tool"""
    pass

@main.command()
@click.option('--type', type=click.Choice(['zyxel', 'zoho']), required=True)
@click.option('--file', type=click.Path(exists=True), required=True)
def analyze(type, file):
    """Analyze logs for exploitation patterns."""
    analyzer = KEVAnalyzer()
    results = analyzer.process_logs(type, file)
    ConsoleReporter.print_findings(results)

@main.command()
@click.option('--targets', required=True, help='CIDR or IP address')
def scan(targets):
    """Scan for exposed management interfaces."""
    scanner = ExposureScanner()
    findings = scanner.run(targets)
    ConsoleReporter.print_scan_results(findings)

if __name__ == '__main__':
    main()