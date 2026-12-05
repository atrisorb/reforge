//! Minimal binary entrypoint for `reforge`.

use anyhow::Result;
use clap::Parser;
use reforge::cli::{Cli, run_cli};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    run_cli(cli).await?;
    Ok(())
}
