//! The regions, and the fixed values each one has.
//!
//! These are public identifiers, not keys. No other input chooses a host.
//!
//! The reference has Europe, Australia, Türkiye, Brazil and MAXUS Europe. Thailand and
//! Israel are from mg-saic-ha.

use std::fmt;

use crate::error::{ProtocolError, Result};

/// The path every endpoint is under.
pub const PATH_PREFIX: &str = "/api.app/v1/";

const MG_TENANT_ID: &str = "459771";
const MG_APP_ID: &str = "com.saicmotor.europecar";

/// A backend of the iSMART apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SaicRegion {
    /// MG in Europe.
    Eu,
    /// MG in Australia and New Zealand.
    Au,
    /// MG in Türkiye.
    Tr,
    /// MG in Brazil.
    Br,
    /// MG in Thailand.
    Th,
    /// MG in Israel.
    Il,
    /// MAXUS in Europe.
    MaxusEu,
}

impl SaicRegion {
    /// Every region.
    pub const ALL: [Self; 7] = [
        Self::Eu,
        Self::Au,
        Self::Tr,
        Self::Br,
        Self::Th,
        Self::Il,
        Self::MaxusEu,
    ];

    /// The region's name in this crate, which [`Self::parse`] reads back.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eu => "eu",
            Self::Au => "au",
            Self::Tr => "tr",
            Self::Br => "br",
            Self::Th => "th",
            Self::Il => "il",
            Self::MaxusEu => "maxus_eu",
        }
    }

    /// A region by its name, in any case. `maxus-eu` works as well.
    pub fn parse(name: &str) -> Result<Self> {
        let name = name.trim().to_ascii_lowercase().replace('-', "_");
        Self::ALL
            .into_iter()
            .find(|r| r.as_str() == name)
            .ok_or_else(|| {
                ProtocolError::input("the region is not one of eu, au, tr, br, th, il, maxus_eu")
            })
    }

    /// The gateway's host.
    #[must_use]
    pub fn host(self) -> &'static str {
        match self {
            Self::Eu => "gateway-mg-eu.soimt.com",
            Self::Au => "gateway-mg-au.soimt.com",
            Self::Tr => "gateway-mg-tr.soimt.com",
            Self::Br => "gateway-mg-br.soimt.com",
            Self::Th => "gateway-mg-th.soimt.com",
            Self::Il => "gateway-mg-il.soimt.com",
            Self::MaxusEu => "gateway-maxus-eu.soimt.com",
        }
    }

    /// The URI every endpoint is under.
    #[must_use]
    pub fn base_uri(self) -> String {
        format!("https://{}{PATH_PREFIX}", self.host())
    }

    /// The value of the `REGION` header. MAXUS Europe keeps MG Europe's.
    #[must_use]
    pub fn region_code(self) -> &'static str {
        match self {
            Self::MaxusEu => "eu",
            other => other.as_str(),
        }
    }

    /// The value of the `tenant-id` header, which is also part of every key.
    #[must_use]
    pub fn tenant_id(self) -> &'static str {
        match self {
            Self::MaxusEu => "590224",
            _ => MG_TENANT_ID,
        }
    }

    /// The app's id, which ends the device id of a sign-in.
    #[must_use]
    pub fn device_app_id(self) -> &'static str {
        match self {
            Self::MaxusEu => "com.saicmaxus.ismarteu",
            _ => MG_APP_ID,
        }
    }
}

impl fmt::Display for SaicRegion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_reads_back() {
        for region in SaicRegion::ALL {
            assert_eq!(SaicRegion::parse(region.as_str()), Ok(region));
            assert_eq!(region.to_string(), region.as_str());
        }
        assert_eq!(SaicRegion::parse(" MAXUS-EU "), Ok(SaicRegion::MaxusEu));
        for bad in ["", "cn", "e u", "gateway-mg-eu.soimt.com"] {
            assert!(SaicRegion::parse(bad).is_err(), "{bad}");
        }
    }

    /// The reference has no Thailand or Israel, so no vector covers them.
    #[test]
    fn the_regions_from_mg_saic_ha() {
        for (region, host, code) in [
            (SaicRegion::Th, "gateway-mg-th.soimt.com", "th"),
            (SaicRegion::Il, "gateway-mg-il.soimt.com", "il"),
        ] {
            assert_eq!(region.base_uri(), format!("https://{host}/api.app/v1/"));
            assert_eq!(region.region_code(), code);
            assert_eq!(region.tenant_id(), "459771");
            assert_eq!(region.device_app_id(), "com.saicmotor.europecar");
        }
    }
}
