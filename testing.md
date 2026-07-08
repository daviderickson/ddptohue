# Local Add-on Testing

## Prerequisites

- Java 21 and Maven installed on your development machine
- [SSH & Terminal add-on](https://github.com/hassio-addons/addon-ssh) installed and running in Home Assistant (default port: 22222)

## Deploy to Home Assistant

Run the deploy script from the repo root:

```bash
./deploy-local-addon.sh
```

By default the script targets `homeassistant.local` on port `22222` as `root`. Override any of these with environment variables:

```bash
HA_HOST=192.168.1.50 HA_PORT=22222 ./deploy-local-addon.sh
```

The script builds the jar, stages the add-on files with a local-copy Dockerfile, and SCPs everything to `/addons/ddptohue/` on the HA host.

## Install in Home Assistant

### 1. Discover the add-on

- Go to **Settings → Apps → Install app**
- Click **⋮** (top right) → **Check for updates**
- The **ddptohue** add-on appears under **Local add-ons**

### 2. Install and build

- Click the add-on → **Install**
- Home Assistant builds the Docker image on the device (takes a minute or two)

### 3. Run init mode

Before the add-on can stream to your Hue bridge it needs to register credentials:

1. Press the **link button** on your Hue bridge
2. In the add-on's **Configuration** tab set:
   - `mode`: **init**
   - `bridge_ip`: IP address of your Hue bridge
   - `app_name`: a label, e.g. `ddptohue#home`
3. Click **Save**, then go to the **Info** tab and click **Start**
4. Open the **Log** tab and wait for the success message — it lists your Entertainment Configurations and their channel layout
5. Click **Stop**

The add-on writes `ddptohue.properties` to `/addon_configs/ddptohue/` on the HA host. This file contains your bridge credentials and the channel mappings discovered during init.

### 4. Edit channel mappings (if needed)

Click **Open Web UI** on the add-on's Info tab. This opens a built-in editor showing `ddptohue.properties` directly — adjust the `channel.<hue-channel-id>=<ddp-pixel-index>` lines and click **Save**. The log output from init shows the full channel layout to use as a reference.

### 5. Switch to run mode

1. In the **Configuration** tab set `mode` back to **run**
2. Click **Save**
3. Click **Start** — the add-on is now listening for DDP packets

### Redeploying after code changes

Re-run `deploy-local-addon.sh`, then in Home Assistant:

- **Info** tab → **Stop** → wait a moment → **Start**

HA does not automatically rebuild the image when files change; to force a rebuild:

- **Info** tab → **⋮** → **Rebuild** (this reinstalls the add-on from the updated files)
