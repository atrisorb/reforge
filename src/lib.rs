//! `reforge` — Universal cross-platform CLI/TUI LLM agent client specialized
//! for software reverse engineering.

pub mod agent;
pub mod awareness;
pub mod cli;
pub mod config;
pub mod connectors;
pub mod error;
pub mod git;
pub mod integrations;
pub mod llm;
mod persistence;
pub mod pipeline;
pub mod re;
pub mod session;
pub mod setup;
pub mod theme;
pub mod tui;
pub mod web;
