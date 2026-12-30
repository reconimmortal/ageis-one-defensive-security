-- Migration 0024 (SQLite DOWN): Drop session recovery challenges table.
DROP TABLE IF EXISTS iam_session_recovery_challenges;
