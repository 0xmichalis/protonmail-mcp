mod attachments;
mod bridge;
mod config;
mod draft;
mod mail;
mod markup;
mod server;
mod utf7;

use std::env;
use std::process::ExitCode;
use std::time::Duration;

use rmcp::ServiceExt;
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::transport::stdio;
use tokio::time::timeout;

use crate::config::{BridgeEndpoint, Credentials};
use crate::server::MailServer;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_REQUEST_BYTES: usize = 144 * 1024;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let mut args = env::args_os().skip(1);
    match (args.next(), args.next()) {
        (Some(flag), None) if flag == "--check" => {
            let endpoint = BridgeEndpoint::from_env()?;
            timeout(REQUEST_TIMEOUT, bridge::check(&endpoint))
                .await
                .map_err(|_| "Bridge check timed out".to_owned())?
                .map_err(|error| error.to_string())?;
            println!("Proton Mail Bridge STARTTLS and certificate verified on loopback.");
            return Ok(());
        }
        (None, None) => {}
        _ => return Err("Usage: protonmail-mcp [--check]".to_owned()),
    }

    let server = MailServer::new(
        BridgeEndpoint::from_env()?,
        Credentials::from_env()?,
        attachments::Uploads::from_env()?,
    );
    let (read, write) = stdio();
    let transport =
        AsyncRwTransport::new_server(read, write).with_max_line_length(MAX_REQUEST_BYTES);
    let service = server
        .serve(transport)
        .await
        .map_err(|_| "MCP initialization failed".to_owned())?;
    service
        .waiting()
        .await
        .map_err(|_| "MCP service stopped unexpectedly".to_owned())?;
    Ok(())
}
