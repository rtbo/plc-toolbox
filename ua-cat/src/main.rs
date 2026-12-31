#[tokio::main]
async fn main() -> std::process::ExitCode {
    let builder = nanoargs::ArgBuilder::new()
        .name("ua-cat")
        .description("A simple OPC UA client for fetching and concatenating values.")
        .option(
            nanoargs::Opt::new("endpoint")
                .short('e')
                .placeholder("URL")
                .desc("Endpoint URL to connect to")
                .default("opc.tcp://localhost:4840"),
        );

    #[cfg(feature = "crypto")]
    let builder = builder
        .option(
            nanoargs::Opt::new("certificate")
                .short('c')
                .placeholder("FILE")
                .desc("Client certificate file"),
        )
        .option(
            nanoargs::Opt::new("private-key")
                .short('k')
                .placeholder("FILE")
                .desc("Client private key file"),
        );

    let parser = builder.build().expect("Failed to build argument parser");

    let args = match parser.parse_env() {
        Ok(args) => args,
        Err(nanoargs::ParseError::HelpRequested(help)) => {
            println!("{}", help);
            return std::process::ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("Error parsing arguments: {}", e);
            return std::process::ExitCode::FAILURE;
        }
    };

    let config = ua_client::Config {
        endpoint: ua_client::config::Endpoint::Discovery {
            discovery_url: args.get_option("endpoint").unwrap().into(),
        },
        application_uri: "urn:plc-toolbox-testing:client".to_string(),
        ..Default::default()
    };

    #[cfg(feature = "crypto")]
    let config = {
        let mut config = config;
        let cert_file = args.get_option("certificate");
        let key_file = args.get_option("private-key");

        if let (Some(cert_file), Some(key_file)) = (cert_file, key_file) {
            let cert = std::fs::read(cert_file).expect("Failed to read certificate file");
            let key = std::fs::read(key_file).expect("Failed to read private key file");
            let store = ua_client::config::MemPkiStore {
                own_cert: cert,
                own_private_key: key.into(),
                ..Default::default()
            };
            config.security.pki_store = Some(store.into());
        } else if cert_file.is_some() || key_file.is_some() {
            eprintln!("--certificate and --private-key must be provided together.");
            return std::process::ExitCode::FAILURE;
        }
        config
    };

    if let Err(e) = run(config).await {
        eprintln!("Error: {e}");
        std::process::ExitCode::FAILURE
    } else {
        std::process::ExitCode::SUCCESS
    }
}

async fn run(config: ua_client::Config) -> Result<(), ua_client::Error> {
    println!("Running with config: {config:#?}");

    let client = ua_client::Client::connect(config).await?;

    client.close().await?;

    println!("all tasks completed successfully");

    // let root = "i=84";
    // client.browse(root.to_string()).await?;
    // browse(&client, &root, 0).await?;
    Ok(())
}

// async fn browse(client: &AsyncClient, node_id: &ua::NodeId, indent: usize) -> Result<(), Error> {
//     for _ in 0..indent {
//         print!("  ");
//     }
//     print!("{}", node_id);
//     let display_name = client.read_attribute(node_id, &ua::AttributeId::DISPLAYNAME).await?;
//     if let Some(display_name) = display_name.scalar_value() {
//         let dname = display_name.to_value();
//         if let open62541::VariantValue::Scalar(open62541::ScalarValue::LocalizedText(lt)) = dname {
//             print!("     {}", lt.text());
//         }
//     }
//     println!();

//     let browse_desc = ua::BrowseDescription::default().with_node_id(node_id);
//     let (refs, _) = client.browse(&browse_desc).await?;
//     for r in refs {
//         Box::pin(browse(client, &r.node_id().node_id(), indent + 1)).await?;
//     }
//     Ok(())
// }
