use std::{
    fs::File,
    io::{self, BufRead, Write},
    path::Path,
};

use colored::*;
use indexmap::IndexMap;
use indicatif::{MultiProgress, ProgressBar, ProgressDrawTarget, ProgressStyle};
use url::Url;

use crate::{RANDOM_CHARSET, config::structs::Config};

pub fn progress_style_learn_requests(config: &Config) -> ProgressStyle {
    if config.disable_colors {
        ProgressStyle::with_template(&format!(
            "{{prefix}} {{bar:{}}} {{pos:>7}}/{{len:7}}",
            config.progress_bar_len
        ))
        .unwrap()
        .progress_chars("**-")
    } else {
        ProgressStyle::with_template(&format!(
            "{{prefix}} {{bar:{}.cyan/green}} {{pos:>7}}/{{len:7}}",
            config.progress_bar_len
        ))
        .unwrap()
        .progress_chars("**-")
    }
}

pub fn progress_style_check_requests(config: &Config) -> ProgressStyle {
    if config.disable_colors {
        ProgressStyle::with_template(&format!(
            "{{prefix}} {{bar:{}}} {{pos:>7}}/{{len:7}}",
            config.progress_bar_len
        ))
        .unwrap()
        .progress_chars("##-")
    } else {
        ProgressStyle::with_template(&format!(
            "{{prefix}} {{bar:{}.cyan/blue}} {{pos:>7}}/{{len:7}}",
            config.progress_bar_len
        ))
        .unwrap()
        .progress_chars("##-")
    }
}

/// prints informative messages/non critical errors
pub fn info<S: Into<String>, T: std::fmt::Display>(
    config: &Config,
    id: usize,
    progress_bar: &ProgressBar,
    word: S,
    msg: T,
) {
    if config.verbose > 0 {
        let id = if is_id_important(config) {
            format!("{} ", color_id(id))
        } else {
            String::new()
        };

        let message = format!("{}[{}] {}", id, word.into().yellow(), msg);

        // in case progress bars are hidden -- the messages from progress_bar.println arent' displayed, so we need to use writeln instead
        if config.disable_progress_bar {
            writeln!(io::stdout(), "{}", message).ok();
        } else {
            progress_bar.println(message);
        }
    }
}

/// prints errors. Progress_bar may be null in case the error happened too early (before requests)
pub fn error<T: std::fmt::Display>(
    msg: T,
    url: Option<&str>,
    progress_bar: Option<&ProgressBar>,
    config: Option<&Config>,
) {
    let message = match url {
        Some(url) => format!("{} [{}] {}", "[#]".red(), url, msg),
        None => format!("{} {}", "[#]".red(), msg),
    };

    match progress_bar {
        Some(progress_bar) if !config.is_some_and(|config| config.disable_progress_bar) => {
            progress_bar.println(message);
        }
        _ => {
            writeln!(io::stdout(), "{}", message).ok();
        }
    }
}

/// initialize progress bars for every url set
pub fn init_progress(config: &Config) -> Vec<(ProgressBar, Vec<String>)> {
    let mut urls_to_progress = Vec::new();
    let m = MultiProgress::new();

    // we're creating an empty progress bar to make one empty line between progress bars and the tool's output
    let empty_line = m.add(ProgressBar::new(128));
    let empty_sty = ProgressStyle::with_template(" ").unwrap();
    empty_line.set_style(empty_sty.clone());
    empty_line.inc(1);
    urls_to_progress.push((empty_line, vec![String::new()]));

    // in case --one-worker-per-host option is provided -- each url set contains urls with one host
    // otherwise it's just url sets with one url
    let urls = if config.one_worker_per_host {
        order_urls(&config.urls)
    } else {
        config.urls.iter().map(|x| vec![x.to_owned()]).collect()
    };

    // append progress bars one after another and push them to urls_to_progress
    for url_set in urls {
        let pb = m.insert_from_back(0, ProgressBar::new(0));

        pb.set_style(empty_sty.clone());

        if config.disable_progress_bar {
            pb.set_draw_target(ProgressDrawTarget::hidden());
        }

        urls_to_progress.push((pb, url_set));
    }

    urls_to_progress
}

/// read wordlist with parameters
pub fn read_lines<P>(filename: P) -> io::Result<io::Lines<io::BufReader<File>>>
where
    P: AsRef<Path>,
{
    let file = File::open(filename)?;
    Ok(io::BufReader::new(file).lines())
}

/// read parameters from stdin
pub fn read_stdin_lines() -> Vec<String> {
    let stdin = io::stdin();
    collect_valid_lines(stdin.lock().lines())
}

/// Collect decoded lines while skipping invalid UTF-8 and stopping on real I/O errors.
pub fn collect_valid_lines<I>(lines: I) -> Vec<String>
where
    I: Iterator<Item = io::Result<String>>,
{
    let mut result = Vec::new();
    for line in lines {
        match line {
            Ok(line) => result.push(line),
            Err(err) if err.kind() == io::ErrorKind::InvalidData => continue,
            Err(_) => break,
        }
    }
    result
}

/// generate random word of RANDOM_CHARSET chars
pub fn random_line(size: usize) -> String {
    (0..size)
        .map(|_| {
            let idx = rand::random_range(0..RANDOM_CHARSET.len());
            RANDOM_CHARSET[idx] as char
        })
        .collect()
}

/// returns colored id when > 1 url is being tested in the same time
pub fn color_id(id: usize) -> String {
    if id.is_multiple_of(7) {
        id.to_string().white()
    } else if id.is_multiple_of(6) {
        id.to_string().bright_red()
    } else if id.is_multiple_of(5) {
        id.to_string().bright_cyan()
    } else if id.is_multiple_of(4) {
        id.to_string().bright_blue()
    } else if id.is_multiple_of(3) {
        id.to_string().yellow()
    } else if id.is_multiple_of(2) {
        id.to_string().bright_green()
    } else {
        id.to_string().magenta()
    }
    .to_string()
}

/// moves urls with different hosts to different vectors
pub fn order_urls(urls: &[String]) -> Vec<Vec<String>> {
    // IndexMap instead of hashmap for preserving the order
    // IndexMap<HOST, Vec<URL>>
    let mut sorted_urls: IndexMap<String, Vec<String>> = IndexMap::new();
    let mut ordered_urls: Vec<Vec<String>> = Vec::new();

    for url in urls.iter() {
        let parsed_url = Url::parse(url).unwrap();
        let host = parsed_url.host_str().unwrap();

        sorted_urls
            .entry(host.to_owned())
            .or_default()
            .push(url.to_owned());
    }

    for host in sorted_urls.keys() {
        ordered_urls.push(sorted_urls[host].clone())
    }

    ordered_urls
}

/// returns true if more than 1 url is being checked a time
pub fn is_id_important(config: &Config) -> bool {
    !(config.workers == 1 || config.urls.len() == 1 || config.verbose == 0)
}
