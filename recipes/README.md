# Tasker and Samsung Modes and Routines examples

These are manual recipes. Review each task before enabling it. Notifications and phone text remain opt-in.

## Tasker: morning agenda at 07:00

1. Create a Time profile for 07:00.
2. Add an action that runs Termux:Tasker command: python $HOME/aegis_client.py text "Summarize today's calendar and free time".
3. Use Tasker's secure variable storage or Termux's private environment file for the API URL and token. Do not put the token in a shared task export.
4. The phone API invokes the existing Aegis agent; any action still needs Telegram approval.

## Tasker: send shared links

Create an Android Share target task that passes the shared URL to python $HOME/aegis_client.py link %url. A zero-code option is to share the URL directly to the Aegis Telegram chat and use /scanurl <url>.

## Samsung Modes and Routines

Create a time-based routine, such as 07:00 daily, and add an action to open a Termux shortcut that runs the agenda command above. Samsung firmware versions expose different automation actions; if a routine cannot pass a command to Termux, use Tasker or the Telegram share-sheet flow.

## Notification forwarding profile

Only enable this after reviewing the security tradeoff. In Tasker, create a Notification event with an app filter, then run the Termux command python $HOME/aegis_client.py notification %package %app_name %title %text (map those placeholders to the equivalent variables in your Tasker version). The client signs the request. The server independently checks NOTIFICATION_APP_ALLOWLIST, rejects banking/mobile-money/authenticator apps and OTP-like content, redacts number strings, and stores only accepted sanitized notifications. Set NOTIFICATIONS_ENABLED=true, PERSONAL_PHONE_CONFIRMED=true, and exact package IDs in the allowlist. Never export Tasker profiles with the bearer token.
