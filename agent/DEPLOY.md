# Run the Orvane security agent 24/7 (free LiveKit Cloud)

Do this once, in Terminal, inside this `agent` folder.

1. Install the CLI:            brew install livekit-cli
2. Log in (opens browser):     lk cloud auth      -> choose project "Vigil"
3. Create your secrets file:   cp .env.local.example .env.local   then put your GOOGLE_API_KEY in it
                               (do NOT add LIVEKIT_URL / KEY / SECRET, LiveKit adds those itself)
4. Create + deploy the agent:  lk agent create --secrets-file .env.local
5. After any code change:      lk agent deploy
6. Watch logs:                 lk agent logs

Then stop any `python agent.py dev` running on your Mac, so only the cloud agent answers.
Optional: VIGIL_MAX_MINUTES (default 6) caps each demo session to save free-tier minutes.
