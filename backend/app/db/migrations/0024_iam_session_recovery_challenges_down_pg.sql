-- Migration 0024 (PostgreSQL DOWN): Drop session recovery challenges table.
DROP TABLE IF EXISTS iam_session_recovery_challenges;
