use ua_core::ua;
#[cfg(feature = "crypto")]
use ua_security::crypto;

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
        )
        .option(
            nanoargs::Opt::new("pki-store")
                .short('p')
                .placeholder("DIR")
                .desc("Directory containing trusted CA certificates"),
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
        endpoint_url: args.get_option("endpoint").unwrap().to_string(),
        application_uri: "urn:plc-toolbox-testing:client".to_string(),
        ..Default::default()
    };

    #[cfg(feature = "crypto")]
    let config = {
        let mut config = config;
        if let Some(cert_file) = args.get_option("certificate") {
            let cert = std::fs::read(cert_file)
                .expect("Failed to read certificate file");
            config.security.certificate = crypto::der::from_pem_or_der(cert)
                .expect("Failed to parse certificate");
        } 
        if let Some(key_file) = args.get_option("private-key") {
            let key = std::fs::read(key_file)
                .expect("Failed to read private key file");
            config.security.private_key = crypto::der::from_pem_or_der(key)
                .expect("Failed to parse private key");
        }
        if let Some(_pki_dir) = args.get_option("pki-store") {
            config.security.pki_store = Some(());
        }
        config
    };

    if let Err(e) = run(config).await {
        eprintln!("Error: {}", e.name());
        eprintln!("{}", e.explanation());
        std::process::ExitCode::FAILURE
    } else {
        std::process::ExitCode::SUCCESS
    }
}

async fn run(config: ua_client::Config) -> Result<(), ua::StatusCode> {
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
