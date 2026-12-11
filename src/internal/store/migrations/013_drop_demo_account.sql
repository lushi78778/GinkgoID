DROP TRIGGER IF EXISTS demo_account_fixed_credentials;
UPDATE users SET is_demo = 0 WHERE is_demo <> 0;
