-- Migration 0025 (PostgreSQL DOWN): Rollback Endpoint Inventory & FIM Events
DROP TABLE IF EXISTS fim_events;
DROP TABLE IF EXISTS endpoints;
