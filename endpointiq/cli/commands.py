"""CLI command implementations and Rich terminal formatting for EndpointIQ."""

from pathlib import Path
from typing import Annotated

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from endpointiq.config import EndpointIQConfig
from endpointiq.core.analyzer import PerformanceAnalyzer
from endpointiq.core.monitor import MonitoringEvent
from endpointiq.exceptions import EndpointIQError
from endpointiq.models import CheckResult, HealthStatus, HttpMethod
from endpointiq.reports import generate_csv_report, generate_json_report
from endpointiq.storage.history import HistoryStore
from endpointiq.version import __version__
from endpointiq.watcher import EndpointIQ
from endpointiq.workflows import StepStatus, WorkflowDefinition, WorkflowReport

console = Console()
err_console = Console(stderr=True)


def _status_badge(status: HealthStatus) -> str:
    if status == HealthStatus.HEALTHY:
        return "[bold green]HEALTHY[/bold green]"
    if status == HealthStatus.DEGRADED:
        return "[bold yellow]DEGRADED[/bold yellow]"
    return "[bold red]UNHEALTHY[/bold red]"


def _step_badge(status: StepStatus) -> str:
    if status == StepStatus.PASSED:
        return "[bold green]PASSED[/bold green]"
    if status == StepStatus.SKIPPED:
        return "[bold yellow]SKIPPED[/bold yellow]"
    return "[bold red]FAILED[/bold red]"


def _parse_headers(raw_headers: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_headers:
        if ":" not in item:
            raise typer.BadParameter(
                f"Invalid header format '{item}'. Expected 'Header-Name: Value'."
            )
        key, value = item.split(":", 1)
        clean_key = key.strip()
        if not clean_key:
            raise typer.BadParameter(f"Empty header name in '{item}'.")
        parsed[clean_key] = value.strip()
    return parsed


def _parse_vars(raw_vars: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for item in raw_vars:
        if "=" not in item:
            raise typer.BadParameter(f"Invalid variable format '{item}'. Expected 'key=value'.")
        key, value = item.split("=", 1)
        clean_key = key.strip()
        if not clean_key:
            raise typer.BadParameter(f"Empty variable name in '{item}'.")
        parsed[clean_key] = value
    return parsed


def render_check_results(
    results: list[CheckResult],
    *,
    title: str = "EndpointIQ Health Check Report",
    target_console: Console | None = None,
) -> None:
    """Render a readable Rich summary table and panel for check results."""
    out = target_console or console
    table = Table(
        title=title,
        box=box.ASCII,
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Endpoint", style="bold", min_width=13, overflow="fold")
    table.add_column("Method", justify="center", no_wrap=True)
    table.add_column("Status", justify="center", no_wrap=True)
    table.add_column("Health", justify="center", no_wrap=True)
    table.add_column("Time (ms)", justify="right", no_wrap=True)
    table.add_column("Details", overflow="fold")

    healthy_count = 0
    degraded_count = 0
    unhealthy_count = 0

    for res in results:
        if res.status == HealthStatus.HEALTHY:
            healthy_count += 1
        elif res.status == HealthStatus.DEGRADED:
            degraded_count += 1
        else:
            unhealthy_count += 1

        code_display = str(res.status_code) if res.status_code is not None else "-"
        details = res.error or (
            f"Server: {res.timing.server_reported_ms:.1f} ms"
            if res.timing.server_reported_ms is not None
            else "OK"
        )
        if res.validation_errors:
            details = "; ".join(res.validation_errors)

        table.add_row(
            res.name,
            res.method.value,
            code_display,
            _status_badge(res.status),
            f"{res.response_time:.2f}",
            details,
        )

    out.print(table)
    summary = (
        f"Total: {len(results)} | "
        f"[green]Healthy: {healthy_count}[/green] | "
        f"[yellow]Degraded: {degraded_count}[/yellow] | "
        f"[red]Unhealthy: {unhealthy_count}[/red]"
    )
    out.print(Panel(summary, box=box.ASCII, expand=False))


def render_workflow_report(
    report: WorkflowReport,
    *,
    target_console: Console | None = None,
) -> None:
    """Render a Rich table summarizing multi-step workflow execution."""
    out = target_console or console
    table = Table(
        title=f"Workflow: {report.workflow_name}",
        box=box.ASCII,
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("#", justify="right", no_wrap=True)
    table.add_column("Step", style="bold", min_width=12, overflow="fold")
    table.add_column("Method", justify="center", no_wrap=True)
    table.add_column("Code", justify="center", no_wrap=True)
    table.add_column("Outcome", justify="center", no_wrap=True)
    table.add_column("Time (ms)", justify="right", no_wrap=True)
    table.add_column("Details", overflow="fold")

    for step in report.steps:
        details = step.error or (
            f"Extracted: {', '.join(step.extracted_variables.keys())}"
            if step.extracted_variables
            else "OK"
        )
        table.add_row(
            str(step.step_index),
            step.step_name,
            step.method.value,
            str(step.status_code) if step.status_code is not None else "-",
            _step_badge(step.status),
            f"{step.duration_ms:.2f}",
            details,
        )

    out.print(table)
    state_label = (
        "[bold green]PASSED[/bold green]" if report.success else "[bold red]FAILED[/bold red]"
    )
    summary = (
        f"Status: {state_label} | Steps: {report.total_steps} | "
        f"Passed: {report.passed_steps} | Failed: {report.failed_steps} | "
        f"Skipped: {report.skipped_steps} | Total: {report.total_duration_ms:.2f} ms"
    )
    out.print(Panel(summary, box=box.ASCII, expand=False))


def version_command() -> None:
    """Show EndpointIQ version information."""
    console.print(f"[bold cyan]EndpointIQ[/bold cyan] v{__version__}")


def check_command(
    url: Annotated[
        str | None,
        typer.Argument(help="Target API URL to check (omit if using --config)."),
    ] = None,
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", help="Path to an EndpointIQ YAML config file."),
    ] = None,
    name: Annotated[
        str | None,
        typer.Option("--name", "-n", help="Display name for the endpoint."),
    ] = None,
    method: Annotated[
        HttpMethod,
        typer.Option("--method", "-X", help="HTTP method to send."),
    ] = HttpMethod.GET,
    expected_status: Annotated[
        list[int] | None,
        typer.Option("--expected-status", "-s", help="Expected HTTP status code (repeatable)."),
    ] = None,
    timeout: Annotated[
        float | None,
        typer.Option("--timeout", "-t", help="Request timeout in seconds."),
    ] = None,
    retries: Annotated[
        int | None,
        typer.Option("--retries", "-r", help="Retry count for idempotent requests."),
    ] = None,
    header: Annotated[
        list[str] | None,
        typer.Option("--header", "-H", help="Custom HTTP header as 'Key: Value' (repeatable)."),
    ] = None,
    slow_threshold: Annotated[
        float | None,
        typer.Option("--slow-threshold", help="Slow response threshold in milliseconds."),
    ] = None,
    allow_private: Annotated[
        bool,
        typer.Option(
            "--allow-private",
            help="Permit requests to loopback, private, or internal network addresses.",
        ),
    ] = False,
    insecure: Annotated[
        bool,
        typer.Option(
            "--insecure",
            help="Disable TLS certificate verification (not recommended for production).",
        ),
    ] = False,
    report_format: Annotated[
        str | None,
        typer.Option("--report-format", help="Optional report export format: json or csv."),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Optional file path to save exported report."),
    ] = None,
) -> None:
    """Check one endpoint by URL or multiple endpoints from a YAML config file."""
    if config is None and url is None:
        err_console.print("[red]Error:[/red] Provide either a target URL or --config <file>.")
        raise typer.Exit(code=2)

    if config is not None and url is not None:
        err_console.print("[red]Error:[/red] Provide either a URL or --config, not both.")
        raise typer.Exit(code=2)

    if insecure:
        err_console.print(
            "[yellow]Warning:[/yellow] TLS certificate verification is disabled (--insecure)."
        )

    try:
        if config is not None:
            loaded_cfg = EndpointIQConfig.from_yaml(config)
            overrides: dict[str, object] = {}
            if timeout is not None:
                overrides["timeout"] = timeout
            if retries is not None:
                overrides["retries"] = retries
            if slow_threshold is not None:
                overrides["slow_threshold_ms"] = slow_threshold
            if allow_private:
                overrides["allow_private_networks"] = True
            if insecure:
                overrides["verify_ssl"] = False
            iq = EndpointIQ(config=loaded_cfg, **overrides)  # type: ignore[arg-type]
        else:
            parsed_headers = _parse_headers(header or [])
            iq = EndpointIQ(
                timeout=timeout,
                retries=retries,
                slow_threshold_ms=slow_threshold,
                allow_private_networks=allow_private,
                verify_ssl=not insecure,
            )
            iq.add_endpoint(
                name=name or (url or "Target API"),
                url=url or "",
                method=method,
                expected_status=expected_status if expected_status else 200,
                headers=parsed_headers,
            )

        with iq:
            if not iq.endpoints:
                err_console.print("[yellow]No endpoints configured to check.[/yellow]")
                raise typer.Exit(code=2)
            results = iq.check_all()
            if report_format is not None:
                rendered_report = iq.export_report(
                    results,
                    format=report_format,
                    output_path=output,
                )
                if output is None:
                    console.print(rendered_report)
                else:
                    console.print(f"[green]Report written to {output}[/green]")

        render_check_results(results)
        if any(not res.is_up for res in results):
            raise typer.Exit(code=1)
    except (EndpointIQError, ValueError) as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc


def monitor_command(
    config: Annotated[
        Path,
        typer.Argument(help="Path to an EndpointIQ YAML configuration file."),
    ],
    interval: Annotated[
        float | None,
        typer.Option("--interval", "-i", help="Override monitoring interval in seconds."),
    ] = None,
    cycles: Annotated[
        int | None,
        typer.Option("--cycles", "-n", help="Stop automatically after N monitoring cycles."),
    ] = None,
    once: Annotated[
        bool,
        typer.Option("--once", help="Run a single monitoring cycle and exit."),
    ] = False,
    db: Annotated[
        Path | None,
        typer.Option("--db", help="Override SQLite history database path."),
    ] = None,
    no_storage: Annotated[
        bool,
        typer.Option("--no-storage", help="Disable SQLite persistence during monitoring."),
    ] = False,
    allow_private: Annotated[
        bool,
        typer.Option(
            "--allow-private",
            help="Permit requests to loopback, private, or internal network addresses.",
        ),
    ] = False,
) -> None:
    """Continuously monitor endpoints defined in a YAML configuration file."""
    target_cycles = 1 if once else cycles
    if target_cycles is not None and target_cycles < 1:
        err_console.print("[red]Error:[/red] --cycles must be >= 1.")
        raise typer.Exit(code=2)

    try:
        loaded_cfg = EndpointIQConfig.from_yaml(config)
        if not loaded_cfg.endpoints:
            err_console.print("[yellow]No endpoints configured in YAML file.[/yellow]")
            raise typer.Exit(code=2)

        enable_storage = not no_storage
        overrides: dict[str, object] = {"enable_storage": enable_storage}
        if interval is not None:
            overrides["interval"] = interval
        if db is not None:
            overrides["storage_path"] = db
        if allow_private:
            overrides["allow_private_networks"] = True

        with EndpointIQ(config=loaded_cfg, **overrides) as iq:  # type: ignore[arg-type]
            effective_interval = interval or iq.monitoring_config.interval
            console.print(
                f"[bold cyan]Starting EndpointIQ monitor[/bold cyan] "
                f"({len(iq.endpoints)} endpoints, interval={effective_interval}s)"
            )

            def _on_cycle(cycle_idx: int, results: list[CheckResult]) -> None:
                render_check_results(
                    results,
                    title=f"Monitoring Cycle #{cycle_idx}",
                )

            def _on_event(event: MonitoringEvent) -> None:
                console.print(
                    f"[bold yellow]EVENT [{event.event_type.value}]:[/bold yellow] {event.message}"
                )

            report = iq.monitor(
                max_cycles=target_cycles,
                interval=effective_interval,
                on_cycle=_on_cycle,
                on_event=_on_event,
                install_signal_handlers=True,
            )

        uptime_table = Table(title="Monitoring Session Uptime", box=box.ASCII)
        uptime_table.add_column("Endpoint", style="bold")
        uptime_table.add_column("Uptime (%)", justify="right")
        for ep_name, pct in report.uptime_by_endpoint.items():
            uptime_table.add_row(ep_name, f"{pct:.2f}%")
        console.print(uptime_table)
    except EndpointIQError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc


def report_command(
    db: Annotated[
        Path,
        typer.Option("--db", help="Path to SQLite monitoring history database."),
    ] = Path("./endpointiq.db"),
    format: Annotated[
        str,
        typer.Option("--format", "-f", help="Report format: json or csv."),
    ] = "json",
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write report to a file instead of stdout."),
    ] = None,
    endpoint: Annotated[
        str | None,
        typer.Option("--endpoint", "-e", help="Filter report to a single endpoint name."),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", "-l", help="Maximum number of historical records to include."),
    ] = 100,
    slow_threshold: Annotated[
        float,
        typer.Option("--slow-threshold", help="Slow threshold in ms for analytics."),
    ] = 1000.0,
) -> None:
    """Generate a JSON or CSV report from SQLite monitoring history."""
    if not db.exists():
        err_console.print(f"[red]Error:[/red] Database file not found: {db}")
        raise typer.Exit(code=2)

    fmt = format.strip().lower()
    if fmt not in ("json", "csv"):
        err_console.print(f"[red]Error:[/red] Unsupported format '{format}'. Use 'json' or 'csv'.")
        raise typer.Exit(code=2)

    try:
        with HistoryStore(db) as store:
            records = store.get_history(endpoint_name=endpoint, limit=limit)

        if fmt == "json":
            rendered = generate_json_report(
                records,
                output_path=output,
                slow_threshold_ms=slow_threshold,
            )
        else:
            rendered = generate_csv_report(
                records,
                output_path=output,
                slow_threshold_ms=slow_threshold,
            )

        if output is not None:
            console.print(f"[green]Report ({fmt.upper()}) saved to {output}[/green]")
        else:
            typer.echo(rendered)
    except EndpointIQError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc


def history_command(
    db: Annotated[
        Path,
        typer.Option("--db", help="Path to SQLite monitoring history database."),
    ] = Path("./endpointiq.db"),
    endpoint: Annotated[
        str | None,
        typer.Option("--endpoint", "-e", help="Filter history by endpoint name."),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", "-l", help="Number of recent records to show."),
    ] = 20,
    uptime: Annotated[
        bool,
        typer.Option("--uptime", help="Display uptime and latency percentile summary."),
    ] = True,
) -> None:
    """Display recent check history and uptime statistics from SQLite."""
    if not db.exists():
        err_console.print(f"[red]Error:[/red] Database file not found: {db}")
        raise typer.Exit(code=2)

    try:
        with HistoryStore(db) as store:
            records = store.get_history(endpoint_name=endpoint, limit=limit)
            stats = store.calculate_uptime(endpoint_name=endpoint)

        if not records:
            console.print("[yellow]No historical records found.[/yellow]")
            return

        render_check_results(records, title="EndpointIQ Monitoring History")
        if uptime:
            perf = PerformanceAnalyzer().analyze(records, endpoint_name=endpoint)
            p50 = f"{perf.p50_ms:.2f}" if perf.p50_ms is not None else "N/A"
            p95 = f"{perf.p95_ms:.2f}" if perf.p95_ms is not None else "N/A"
            console.print(
                f"Historical Uptime: [bold]{stats.uptime_percentage:.2f}%[/bold] "
                f"({stats.up_checks}/{stats.total_checks}) | "
                f"p50={p50} ms | p95={p95} ms"
            )
    except EndpointIQError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc


def workflow_run_command(
    workflow_file: Annotated[
        Path,
        typer.Argument(help="Path to YAML workflow definition file."),
    ],
    var: Annotated[
        list[str] | None,
        typer.Option("--var", "-v", help="Override workflow variable as 'key=value'."),
    ] = None,
    allow_private: Annotated[
        bool,
        typer.Option(
            "--allow-private",
            help="Permit requests to loopback, private, or internal network addresses.",
        ),
    ] = False,
    report_out: Annotated[
        Path | None,
        typer.Option("--report", "-o", help="Write workflow execution JSON report to file."),
    ] = None,
) -> None:
    """Execute a multi-step API workflow defined in YAML."""
    try:
        definition = WorkflowDefinition.from_yaml(workflow_file)
        overrides = _parse_vars(var or [])
        with EndpointIQ(allow_private_networks=allow_private if allow_private else None) as iq:
            report = iq.run_workflow(definition, variables=overrides)

        render_workflow_report(report)
        if report_out is not None:
            if report_out.parent and not report_out.parent.exists():
                report_out.parent.mkdir(parents=True, exist_ok=True)
            report_out.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
            console.print(f"[green]Workflow report saved to {report_out}[/green]")

        if not report.success:
            raise typer.Exit(code=1)
    except EndpointIQError as exc:
        err_console.print(f"[red]Error:[/red] {exc}")
        raise typer.Exit(code=2) from exc


def config_validate_command(
    config: Annotated[
        Path,
        typer.Argument(help="Path to an EndpointIQ YAML config file to validate."),
    ],
) -> None:
    """Validate an EndpointIQ YAML configuration file."""
    try:
        loaded = EndpointIQConfig.from_yaml(config)
        console.print(
            f"[bold green]Valid configuration:[/bold green] "
            f"project='{loaded.project.name}', "
            f"endpoints={len(loaded.endpoints)}, "
            f"interval={loaded.monitoring.interval}s"
        )
    except EndpointIQError as exc:
        err_console.print(f"[red]Invalid configuration:[/red] {exc}")
        raise typer.Exit(code=2) from exc
