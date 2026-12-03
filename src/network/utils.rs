use std::{error::Error, sync::LazyLock, time::Duration};

use curl::easy::HttpVersion;
use percent_encoding::{AsciiSet, CONTROLS};
use regex::Regex;
use serde::Serialize;

use crate::{config::structs::Config, utils::random_line};

use super::{curl_client::CurlClient, response::Response};

/// characters to encode in case --encode option provided
pub static FRAGMENT: LazyLock<AsciiSet> = LazyLock::new(|| {
    CONTROLS
        .add(b' ')
        .add(b'"')
        .add(b'<')
        .add(b'>')
        .add(b'`')
        .add(b'&')
        .add(b'#')
        .add(b';')
        .add(b'/')
        .add(b'=')
        .add(b'%')
});

/// enum mainly created for the correct json parsing
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataType {
    /// we need a different data type for json because some json values can be used without quotes (numbers, booleans, ..)
    /// and therefore this type should be treated differently
    Json,

    /// that's from parsed request's content-type header
    /// needs to be ignored in case the injection points not within the body
    /// to exclude false positive /?{"ZXxZPLN":"ons9XDZ", ..} or Cookie: {"ZXxZPLN":"ons9XDZ", ..} queries
    // it still can be bypassed with the correct --data-type argument
    ProbablyJson,

    Urlencoded,
    Headers,
}

/// where to insert parameters
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Copy, Default)]
pub enum InjectionPlace {
    #[default]
    Path,
    Body,
    Headers,
    HeaderValue,
}

pub trait Headers {
    fn contains_key(&self, key: &str) -> bool;
    fn get_index_case_insensitive(&self, key: &str) -> Option<usize>;
    fn get_value(&self, key: &str) -> Option<String>;
    fn get_value_case_insensitive(&self, key: &str) -> Option<String>;
}

impl Headers for Vec<(String, String)> {
    fn contains_key(&self, key: &str) -> bool {
        for (k, _) in self.iter() {
            if k == key {
                return true;
            }
        }
        false
    }

    fn get_index_case_insensitive(&self, key: &str) -> Option<usize> {
        self.iter()
            .position(|r| r.0.to_lowercase() == key.to_ascii_lowercase())
    }

    fn get_value(&self, key: &str) -> Option<String> {
        for (k, v) in self.iter() {
            if k == key {
                return Some(v.to_owned());
            }
        }
        None
    }

    fn get_value_case_insensitive(&self, key: &str) -> Option<String> {
        let key = key.to_lowercase();
        for (k, v) in self.iter() {
            if k.to_lowercase() == key {
                return Some(v.to_owned());
            }
        }
        None
    }
}

/// writes request and response to a file
/// return file location
pub(super) fn save_request(
    config: &Config,
    response: &Response,
    param_key: &str,
) -> Result<String, Box<dyn Error>> {
    let output = response.print_all();

    let filename = format!(
        "{}/{}-{}-{}-{}",
        config.save_responses,
        response.request.as_ref().unwrap().defaults.host,
        response
            .request
            .as_ref()
            .unwrap()
            .defaults
            .method
            .to_lowercase(),
        param_key,
        random_line(3) //nonce to prevent overwrites
    );

    std::fs::write(&filename, output)?;

    Ok(filename)
}

pub fn create_client(config: &Config, replay: bool) -> Result<CurlClient, Box<dyn Error>> {
    let proxy = if replay {
        if config.replay_proxy.is_empty() {
            None
        } else {
            Some(config.replay_proxy.clone())
        }
    } else if config.proxy.is_empty() {
        None
    } else {
        Some(config.proxy.clone())
    };

    let timeout = Some(Duration::from_secs(config.timeout as u64));

    let http_version = match config.http_version {
        Some(http::Version::HTTP_11) => HttpVersion::V11,
        Some(http::Version::HTTP_2) => HttpVersion::V2PriorKnowledge,
        _ => HttpVersion::Any,
    };

    Ok(CurlClient::new(
        proxy,
        timeout,
        config.follow_redirects,
        http_version,
    ))
}

/// check whether the content is binary
/// so we can ignore the body in comparing
/// a few reasons for it:
/// 1. the comparing of binary content takes a lot of time
/// 2. page diff anyway will be checked by the content-length header
///    because the content-length header usually static for binary files
pub fn is_binary_content(content_type: Option<String>) -> bool {
    static RE_BINARY_MIME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            "((video|audio|font|image)/\
    |\
    /(zip|octet-stream|x-tar|vnd\\.rar|pdf|gzip|epub-zip|x-bzip|x-bzip2|x-freearc|x-7z-compressed))"
        ).unwrap()
    });

    content_type.is_some() && RE_BINARY_MIME.is_match(&content_type.unwrap())
}
