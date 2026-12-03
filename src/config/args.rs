use crate::{
    config::{
        structs::Config,
        utils::{convert_to_string_if_some, parse_request},
    },
    network::{
        target::raw_path_from_url,
        utils::{DataType, Headers},
    },
};
use clap::{Arg, ArgAction, Command};
use std::{
    collections::HashMap,
    error::Error,
    fs,
    io::{self, Write},
};
use tokio::time::Duration;
use url::Url;

use super::utils::{add_default_headers, mimic_browser_headers, read_urls_if_possible};

pub fn get_config() -> Result<Config, Box<dyn Error>> {
    let app = Command::new("x8")
        .version(env!("CARGO_PKG_VERSION"))
        .author("sh1yo <sh1yo@tuta.io>")
        .about("Hidden parameters discovery suite")
        .arg(Arg::new("url")
            .short('u')
            .long("url")
            .help("You can add a custom injection point with %s.\nMultiple urls and filenames are supported:\n-u filename.txt\n-u https://url1 http://url2")
            .num_args(1..)
            .conflicts_with("request")
        )
        .arg(Arg::new("request")
            .short('r')
            .long("request")
            .help("The file with the raw http request")
            .num_args(1)
            .conflicts_with("url")
        )
        .arg(Arg::new("proto")
            .long("proto")
            .help("Protocol to use with request file (default is \"https\")")
            .num_args(1)
            .requires("request")
            .conflicts_with("url")
        )
        .arg(Arg::new("port")
            .long("port")
            .short('p')
            .help("Port to use with request file")
            .num_args(1)
            .requires("request")
            .conflicts_with("url")
        )
        .arg(Arg::new("split-by")
            .long("split-by")
            .help("Split the request into lines by the provided sequence. By default splits by \\r, \\n and \\r\\n")
            .num_args(1)
            .requires("request")
            .conflicts_with("url")
        )
        .arg(
            Arg::new("wordlist")
                .short('w')
                .long("wordlist")
                .help("The file with parameters (leave empty to read from stdin)")
                .default_value("")
                .num_args(1),
        )
        .arg(
            Arg::new("parameter-template")
                .short('P')
                .long("param-template")
                .help("%k - key, %v - value. Example: --param-template 'user[%k]=%v'\nDefault: urlencoded - <%k=%v>, json - <\"%k\":%v>, headers - <%k=%v>")
                .num_args(1),
        )
        .arg(
            Arg::new("joiner")
                .short('j')
                .long("joiner")
                .help("How to join parameter templates. Example: --joiner '&'\nDefault: urlencoded - '&', json - ', ', header values - '; '")
                .num_args(1),
        )
        .arg(
            Arg::new("body")
                .short('b')
                .long("body")
                .help("Example: --body '{\"x\":{%s}}'\nAvailable variables: {{random}}")
                .value_name("body")
                .num_args(1)
                .conflicts_with("request")
        )
        .arg(
            Arg::new("data-type")
                .short('t')
                .long("data-type")
                .help("Available: urlencode, json\nCan be detected automatically if --body is specified (default is \"urlencode\")")
                .value_name("data-type")
                .num_args(1)
        )
        .arg(
            Arg::new("proxy")
                .short('x')
                .long("proxy")
                .value_name("proxy")
                .num_args(1)
        )
        .arg(
            Arg::new("burp-proxy")
                .short('B')
                .help("Equal to -x http://localhost:8080")
                .action(ArgAction::SetTrue)
                .conflicts_with("proxy")
        )
        .arg(
            Arg::new("delay")
                .short('d')
                .long("delay")
                .value_name("Delay between requests in milliseconds")
                .default_value("0")
                .num_args(1)
        )
        .arg(
            Arg::new("output")
                .short('o')
                .long("output")
                .value_name("file")
                .num_args(1)
        )
        .arg(
            Arg::new("output-format")
                .short('O')
                .long("output-format")
                .help("standart, json, url, request")
                .default_value("standart")
                .num_args(1)
        )
        .arg(
            Arg::new("append")
                .long("append")
                .help("Append to the output file instead of overwriting it.")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("remove-empty")
                .long("remove-empty")
                .requires("output")
                .help("Skip writing to file outputs of url:method pairs without found parameters")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("method")
                .short('X')
                .long("method")
                .value_name("methods")
                .help("Multiple values are supported: -X GET POST")
                .num_args(1..)
                .conflicts_with("request")
        )
        .arg(
            Arg::new("headers")
                .short('H')
                .help("Example: -H 'one:one' 'two:two'")
                .num_args(1..)
                .conflicts_with("request")
        )
        .arg(
            Arg::new("invert")
                .long("invert")
                .help("By default, parameters are sent within the body only in case POST,PUT,PATCH,DELETE methods are used.
It's possible to overwrite this behavior by specifying the option")
                .action(ArgAction::SetTrue)
                .conflicts_with("headers-discovery")
        )
        .arg(
            Arg::new("headers-discovery")
            .long("headers")
            .help("Switch to header discovery mode.\nNOTE Content-Length and Host headers are automatically removed from the list")
            .action(ArgAction::SetTrue)
            .conflicts_with("invert")
        )
        .arg(
            Arg::new("force")
                .long("force")
                .help("Force searching for parameters on pages > 25MB. Remove an error in case there's 1 worker with --one-worker-per-host option.")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("disable-custom-parameters")
                .long("disable-custom-parameters")
                .help("Do not automatically check parameters like admin=true")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("disable-colors")
                .long("disable-colors")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("force-enable-colors")
                .long("force-enable-colors")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("disable-trustdns")
                .long("disable-trustdns")
                .help("Accepted for compatibility; no effect with the bundled resolver")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("disable-progress-bar")
                .long("disable-progress-bar")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("progress-bar-len")
                .long("progress-bar-len")
                .default_value("26")
                .num_args(1)
        )
        .arg(
            Arg::new("replay-once")
                .long("replay-once")
                .help("If a replay proxy is specified, send all found parameters within one request.")
                .requires("replay-proxy")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("replay-proxy")
                .num_args(1)
                .long("replay-proxy")
                .help("Request target with every found parameter via the replay proxy at the end.")
        )
        .arg(
            Arg::new("custom-parameters")
                .long("custom-parameters")
                .help("Check these parameters with non-random values like true/false yes/no\n(default is \"admin bot captcha debug disable encryption env show sso test waf\")")
                .num_args(1..)
                .conflicts_with("disable-custom-parameters")
        )
        .arg(
            Arg::new("custom-values")
                .long("custom-values")
                .help("Values for custom parameters (default is \"1 0 false off null true yes no\")")
                .num_args(1..)
                .conflicts_with("disable-custom-parameters")
        )
        .arg(
            Arg::new("follow-redirects")
                .long("follow-redirects")
                .short('L')
                .help("Follow redirections")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("encode")
                .long("encode")
                .help("Encodes query or body before making a request, i.e & -> %26, = -> %3D\nList of chars to encode: \", `, , <, >, &, #, ;, /, =, %")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("strict")
                .long("strict")
                .help("Only report parameters that have changed the different parts of a page")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("test")
                .long("test")
                .help("Prints request and response")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("verbose")
                .long("verbose")
                .short('v')
                .help("Verbose level 0/1/2")
                .default_value("1")
                .num_args(1)
        )
        .arg(
            Arg::new("save-responses")
                .long("save-responses")
                .help("Save request and response to a directory when a parameter is found")
                .num_args(1)
        )
        .arg(
            Arg::new("learn-requests-count")
                .long("learn-requests")
                .help("Set the custom number of learn requests.")
                .default_value("9")
                .num_args(1)
        )
        .arg(
            Arg::new("recursion-depth")
                .long("recursion-depth")
                .help("Check the same list of parameters with the found parameters until there are no new parameters to be found.
Conflicts with --verify for now.")
                .num_args(1)
                .conflicts_with("verify")
        )
        .arg(
            Arg::new("max")
                .short('m')
                .long("max")
                .help("Change the maximum number of parameters per request.\n(default is <= 256 for query, 64 for headers and 512 for body)")
                .num_args(1)
        )
        .arg(
            Arg::new("timeout")
                .long("timeout")
                .help("HTTP request timeout in seconds.")
                .default_value("15")
                .num_args(1)
        )
        .arg(
            Arg::new("concurrency")
                .short('c')
                .help("The number of concurrent requests per url")
                .default_value("1")
                .num_args(1)
        )
        .arg(
            Arg::new("workers")
                .short('W')
                .long("workers")
                .help("The number of concurrent url checks.\nUse -W0 to run everything in parallel")
                .default_value("1")
                .num_args(1)
        )
        .arg(
            Arg::new("verify")
                .long("verify")
                .help("Verify found parameters.")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("reflected-only")
                .long("reflected-only")
                .help("Disable page comparison and search for reflected parameters only.")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("one-worker-per-host")
                .long("one-worker-per-host")
                .help("Multiple urls with the same host will be checked one after another,\nwhile urls with different hosts - are in parallel.\nDoesn't increase the number of workers")
                .action(ArgAction::SetTrue)
        )
        .arg(
            Arg::new("mimic-browser")
                .long("mimic-browser")
                .help("Add default headers that browsers usually set.")
                .action(ArgAction::SetTrue)
                .conflicts_with("request")
        )
        .arg(
            Arg::new("http")
                .long("http")
                .help("HTTP version. Supported versions: --http 1.1, --http 2")
                .num_args(1)
        ).arg(
            Arg::new("check-binary")
                .long("check-binary")
                .help("Check the body of responses with binary content types")
                .action(ArgAction::SetTrue)
        ).arg(
            Arg::new("cookies")
                .long("cookies")
                .help("Shortcut for adding injection point to cookies")
                .action(ArgAction::SetTrue)
        ).arg(
            Arg::new("remove-banner")
                .long("remove-banner")
                .help("Do not print initial banner")
                .action(ArgAction::SetTrue)
        );

    let args = match app.clone().try_get_matches() {
        Ok(args) => args,
        Err(err) => {
            let code = match err.kind() {
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => 0,
                _ => 1,
            };
            err.print().ok();
            std::process::exit(code);
        }
    };

    if args.get_one::<String>("url").is_none() && args.get_one::<String>("request").is_none() {
        Err("A target was not provided")?;
    }

    // parse numbers
    let delay = Duration::from_millis(args.get_one::<String>("delay").unwrap().parse()?);

    let learn_requests_count = args
        .get_one::<String>("learn-requests-count")
        .unwrap()
        .parse()?;
    let concurrency = args.get_one::<String>("concurrency").unwrap().parse()?;
    let workers = args.get_one::<String>("workers").unwrap().parse()?;
    let verbose = args.get_one::<String>("verbose").unwrap().parse()?;
    let timeout = args.get_one::<String>("timeout").unwrap().parse()?;
    let recursion_depth = args
        .get_one::<String>("recursion-depth")
        .map(|x| x.as_str())
        .unwrap_or("0")
        .parse()?;
    let progress_bar_len = args
        .get_one::<String>("progress-bar-len")
        .unwrap()
        .parse()?;

    let max: Option<usize> = match args.get_one::<String>("max") {
        Some(val) => Some(val.parse()?),
        None => None,
    };

    if workers == 1 && args.get_flag("one-worker-per-host") && !args.get_flag("force") {
        Err(
            "The --one-worker-per-host option doesn't increase the amount of workers. \
So there's no point in --one-worker-per-host with 1 worker. \
Increase the amount of workers to remove the error or use --force.",
        )?;
    }

    // try to read request file
    let request = match args.get_one::<String>("request") {
        Some(val) => fs::read_to_string(val)?,
        None => String::new(),
    };

    let data_type = match args.get_one::<String>("data-type") {
        Some(val) => {
            if val == "json" {
                Some(DataType::Json)
            } else if val == "urlencoded" {
                Some(DataType::Urlencoded)
            } else {
                Err("Incorrect --data-type specified")?
            }
        }
        None => None,
    };

    // parse the default request information
    // either via the request file or via provided parameters
    let (methods, urls, mut headers, body, data_type, http_version) = if !request.is_empty() {
        // if the request file is specified - get protocol (https/http) from args, specify scheme and port, and parse request file
        let proto = args
            .get_one::<String>("proto")
            .map(|x| x.as_str())
            .unwrap_or("https")
            .to_string();

        let scheme = proto.replace("://", "");

        let port: Option<u16> = match args.get_one::<String>("port") {
            Some(val) => Some(val.parse()?),
            None => None,
        };

        parse_request(
            &request,
            &scheme,
            port,
            data_type,
            args.get_one::<String>("split-by").map(|x| x.as_str()),
        )?
    } else {
        // parse everything from user-supplied command line arguments
        let methods = match args.get_many::<String>("method") {
            Some(val) => val.map(|x| x.to_string()).collect::<Vec<String>>(),
            None => vec!["GET".to_string()],
        };

        let mut headers: HashMap<&str, String> = HashMap::new();

        if let Some(val) = args.get_many::<String>("headers") {
            for header in val {
                let mut k_v = header.split(':');
                let key = match k_v.next() {
                    Some(val) => val,
                    None => Err("Unable to parse headers")?,
                };
                let value = [
                    match k_v.next() {
                        Some(val) => val.trim().to_owned(),
                        None => Err("Unable to parse headers")?,
                    },
                    k_v.map(|x| ":".to_owned() + x).collect(),
                ]
                .concat();

                headers.insert(key, value);
            }
        };

        // set default headers if weren't specified by a user.
        let headers = if args.get_flag("mimic-browser") {
            mimic_browser_headers(headers)
        } else {
            add_default_headers(headers)
        };

        // TODO replace with ".parse()" or sth like it
        let data_type = match data_type {
            Some(val) => Some(val),
            None => {
                if headers.get_value_case_insensitive("content-type")
                    == Some("application/json".to_string())
                {
                    Some(DataType::ProbablyJson)
                } else {
                    None
                }
            }
        };

        let http_version = if args.get_one::<String>("http").is_some() {
            match args.get_one::<String>("http").unwrap().as_str() {
                "1.1" => Some(http::Version::HTTP_11),
                "2" => Some(http::Version::HTTP_2),
                _ => {
                    writeln!(
                        io::stdout(),
                        "[#] Incorrect http version provided. The argument is ignored"
                    )
                    .ok();
                    None
                }
            }
        } else {
            None
        };

        let url_values: Vec<String> = args
            .get_many::<String>("url")
            .unwrap()
            .map(|x| x.to_string())
            .collect();

        let urls = if url_values.len() == 1 && !url_values[0].contains("://") {
            // it can be a file
            match read_urls_if_possible(&url_values[0])? {
                Some(urls) => urls,
                None => Err("The provided --url value is neither url nor a filename.")?,
            }
        } else {
            url_values
        };

        // Validate each url but keep the original string: the transport needs
        // the raw path (dot segments, escapes, duplicate slashes, spaces).
        for url in urls.iter() {
            // the surrounding whitespace is not a part of an url
            let url = url.trim();
            Url::parse(url)?;
            raw_path_from_url(url).ok_or("Unable to parse url path")?;
        }

        (
            methods,
            urls,
            headers,
            args.get_one::<String>("body")
                .map(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            data_type,
            http_version,
        )
    };

    // generate custom param values like admin=true
    let custom_keys: Vec<String> = match args.get_many::<String>("custom-parameters") {
        Some(val) => val.map(|x| x.to_string()).collect(),
        None => [
            "admin",
            "bot",
            "captcha",
            "debug",
            "disable",
            "encryption",
            "env",
            "show",
            "sso",
            "test",
            "waf",
        ]
        .iter()
        .map(|x| x.to_string())
        .collect(),
    };

    let custom_values: Vec<String> = match args.get_many::<String>("custom-values") {
        Some(val) => val.map(|x| x.to_string()).collect(),
        None => ["1", "0", "false", "off", "null", "true", "yes", "no"]
            .iter()
            .map(|x| x.to_string())
            .collect(),
    };

    let mut custom_parameters: HashMap<String, Vec<String>> =
        HashMap::with_capacity(custom_keys.len());
    for key in custom_keys.iter() {
        let mut values: Vec<String> = Vec::with_capacity(custom_values.len());
        for value in custom_values.iter() {
            values.push(value.to_string());
        }
        custom_parameters.insert(key.to_string(), values);
    }

    // disable colors
    if args.get_flag("disable-colors") {
        colored::control::set_override(false);
    }

    // force enable colors to preseve colors while redirecting output
    if args.get_flag("force-enable-colors") {
        colored::control::set_override(true);
    }

    // decrease verbose by 1 in case > 1 url is being checked in parallel
    // this behavior is explained in docs
    let verbose = if verbose > 0 && !(workers == 1 || urls.len() == 1) {
        verbose - 1
    } else {
        verbose
    };

    let proxy = if args.get_flag("burp-proxy") {
        "http://localhost:8080".to_string()
    } else {
        args.get_one::<String>("proxy")
            .map(|x| x.as_str())
            .unwrap_or("")
            .to_string()
    };

    if args.get_flag("cookies") {
        if let Some(index) = headers.get_index_case_insensitive("cookie") {
            headers[index] = (headers[index].0.clone(), headers[index].1.clone() + ";%s")
        } else {
            headers.push(("Cookie".to_string(), "%s".to_string()));
        }
    }

    // TODO maybe replace empty with None
    Ok(Config {
        urls,
        methods,
        wordlist: args
            .get_one::<String>("wordlist")
            .map(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        custom_parameters,
        proxy,
        replay_proxy: args
            .get_one::<String>("replay-proxy")
            .map(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        replay_once: args.get_flag("replay-once"),
        output_file: args
            .get_one::<String>("output")
            .map(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        save_responses: args
            .get_one::<String>("save-responses")
            .map(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        output_format: args
            .get_one::<String>("output-format")
            .map(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        append: args.get_flag("append"),
        remove_empty: args.get_flag("remove-empty"),
        force: args.get_flag("force"),
        strict: args.get_flag("strict"),
        disable_progress_bar: args.get_flag("disable-progress-bar"),
        progress_bar_len,
        follow_redirects: args.get_flag("follow-redirects"),
        test: args.get_flag("test"),
        verbose,
        learn_requests_count,
        concurrency,
        workers,
        timeout,
        recursion_depth,
        verify: args.get_flag("verify"),
        reflected_only: args.get_flag("reflected-only"),
        http_version,
        template: convert_to_string_if_some(
            args.get_one::<String>("parameter-template")
                .map(|x| x.as_str()),
        ),
        joiner: convert_to_string_if_some(args.get_one::<String>("joiner").map(|x| x.as_str())),
        encode: args.get_flag("encode"),
        disable_custom_parameters: args.get_flag("disable-custom-parameters"),
        one_worker_per_host: args.get_flag("one-worker-per-host"),
        invert: args.get_flag("invert"),
        headers_discovery: args.get_flag("headers-discovery") || args.get_flag("cookies"),
        body,
        delay,
        custom_headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        data_type,
        max,
        disable_colors: args.get_flag("disable-colors"),
        remove_banner: args.get_flag("remove-banner"),
        disable_trustdns: args.get_flag("disable-trustdns"),
        check_binary: args.get_flag("check-binary"),
    })
}
