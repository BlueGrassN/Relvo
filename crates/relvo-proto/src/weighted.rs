//! Signed alternative for a single local TCP egress. The primary stays
//! `HopSpec[0]`. The alternate never becomes an RV relay or a second dial leg.
pub const WEIGHTED_TLS: &str = "relvo.weighted-tls.v1";

#[derive(Clone, PartialEq, prost::Message)]
pub struct WeightedTls {
    #[prost(uint32, tag = "1")]
    pub primary_weight: u32,
    #[prost(uint32, tag = "2")]
    pub alternate_weight: u32,
    #[prost(string, tag = "3")]
    pub alternate_node_id: String,
    #[prost(string, tag = "4")]
    pub alternate_endpoint: String,
    #[prost(string, tag = "5")]
    pub alternate_server_name: String,
}
