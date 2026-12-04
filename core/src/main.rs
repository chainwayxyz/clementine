//! # Clementine 🍊
//!
//! This is Clementine, Citrea's trust-minimized two-way peg program.
//!
//! Clementine binary acts as a server for the every actor. An entity should
//! spawn multiple actor servers that it needs, in different processes. Meaning
//! Clementine binary should be run multiple times with different arguments.

use clementine_core::{
    actor::Actor,
    aggregator,
    citrea::CitreaClient,
    cli::{get_cli_args, get_config},
    config::ActorRole,
    database::Database,
    identity::print_identity,
    node::requirements::check_general_requirements,
    node::server::bind_configured_listener,
    operator, signer,
    utils::{initialize_logger, initialize_telemetry},
    watchtower,
};
use std::str::FromStr;
use tracing::{level_filters::LevelFilter, Level};

#[tokio::main]
async fn main() {
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Failed to install rustls crypto provider");

    let args = get_cli_args();

    let level_filter = match args.verbose {
        0 => None,
        other => Some(LevelFilter::from_level(
            Level::from_str(&other.to_string()).unwrap_or(Level::INFO),
        )),
    };

    initialize_logger(level_filter).expect("Failed to initialize logger.");

    let config = get_config(args.clone());

    if let Some(telemetry) = &config.telemetry {
        if let Err(e) = initialize_telemetry(telemetry) {
            tracing::error!("Failed to initialize telemetry listener: {:?}", e);
        }
    }

    print_identity(&config);

    check_general_requirements(&config)
        .await
        .expect("Configuration is invalid");

    let role = args.command.actor();
    Database::hold_process_lock(&config, &format!("clementine {role}"))
        .await
        .unwrap_or_else(|e| panic!("Can't lock the database: {e}"));

    tracing::info!("Running schema script...");
    Database::run_schema_script(&config)
        .await
        .expect("Can't run schema script");

    let database = Database::new(&config)
        .await
        .expect("Can't connect to the database");
    database
        .check_node_identity(
            role,
            Actor::new(config.secret_key, config.protocol_paramset.network).xonly_pk,
        )
        .await
        .unwrap_or_else(|e| panic!("Can't use the database: {e}"));
    database.close().await;

    tracing::info!("Starting {role} server...");
    config
        .validate_config(role)
        .expect("Illegal configuration options!");
    let listener = bind_configured_listener(&config)
        .await
        .expect("Can't bind the gRPC listener");
    let (_, mut handle) = match role {
        ActorRole::Signer => signer::serve::<CitreaClient>(config, listener).await,
        ActorRole::Operator => operator::serve::<CitreaClient>(config, listener).await,
        ActorRole::Aggregator => aggregator::serve::<CitreaClient>(config, listener).await,
        ActorRole::Watchtower => watchtower::serve::<CitreaClient>(config, listener).await,
    }
    .unwrap_or_else(|e| panic!("Can't create {role} server: {e:?}"));
    println!("Server has started successfully.");

    handle.closed().await;
}
