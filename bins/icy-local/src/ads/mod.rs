//! Amazon Ads MCP guardrail integration modules in `icy-local`.

pub mod changes;
pub mod cli;
pub mod client;
pub mod config_limits;
pub mod context;
pub mod control;
pub mod limits;
pub mod passkey;
pub mod routes;
pub mod service;
pub mod token;
pub mod totp;
pub mod usb;
pub mod watch;
pub mod watch_client;

pub use service::{
    AdsApiError, AdsGatewayOptions, AdsService, AdsStartupRecoveryReport, AgentStageStatusView,
    ApproveStageBody, EnrollKeyStartBody, GuardedWriteOutcome, IssueNonceBody, RejectStageBody,
    SqliteAdsExportSource, StageApprovalExecution, localhost_origin_for_port,
    localhost_origin_from_listen_addr, open_cli_export_source_for_approver_keys,
};
pub use watch::{
    AccountCheckOutcome, AccountWatchStatusView, AdsAlertSink, AdsOutsideWatcher,
    AdsWatchTaskHandle, AlertDispatchReport, IcyAlertChannels, OutsideChangeView,
    OutsideChangesReport, WatchSealKey,
};
pub use watch_client::{
    AccountWatchPicture, AdGroupSnapshot, AdsWatchClient, BidAdjustmentsSnapshot,
    CampaignBudgetSnapshot, CampaignSnapshot, HttpAdsWatchClient, MarketplaceBudgetSnapshot,
    TargetSnapshot, WatchReadError,
};
