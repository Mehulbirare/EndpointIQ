"""Main Typer application entry point for EndpointIQ CLI."""

import typer

from endpointiq.cli.commands import (
    check_command,
    config_validate_command,
    history_command,
    monitor_command,
    report_command,
    version_command,
    workflow_run_command,
)

app = typer.Typer(
    name="endpointiq",
    help="EndpointIQ — Monitor Smarter. Test Better. Build Reliably.",
    no_args_is_help=True,
    add_completion=False,
)

workflow_app = typer.Typer(
    name="workflow",
    help="Execute and inspect multi-step API workflows.",
    no_args_is_help=True,
)
config_app = typer.Typer(
    name="config",
    help="Validate and inspect EndpointIQ YAML configurations.",
    no_args_is_help=True,
)

app.command(name="version")(version_command)
app.command(name="check")(check_command)
app.command(name="monitor")(monitor_command)
app.command(name="report")(report_command)
app.command(name="history")(history_command)

workflow_app.command(name="run")(workflow_run_command)
config_app.command(name="validate")(config_validate_command)

app.add_typer(workflow_app, name="workflow")
app.add_typer(config_app, name="config")


if __name__ == "__main__":
    app()
