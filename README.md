# FarhinPatch

Private custom map patch for Epsilon (9.2.7), kept separate from every other patch set.
The Farhin Launcher installs and updates the `Farhin` patch folder; the Farhin Publisher publishes it.

## Install / update

1. Download [FarhinLauncher.zip](FarhinLauncher.zip?raw=1) from this repository and extract it to a normal folder.
2. Run `FarhinLauncher.exe`. Click **Select folder** and choose your Epsilon `_retail_\Patches` folder.
3. Close WoW, click **Update**, select **Farhin**, review the preview and confirm.
4. In the Epsilon launcher's Patches page enable **Farhin**. Farhin replaces Eastern Kingdoms (map 0), so keep any
   other map-0 patch (such as `azeroth`) disabled while Farhin is enabled.

The launcher asks for the Farhin password every time it opens. Patch files only change after you click Update and confirm.
The launcher upgrades itself automatically at start-up when a newer signed Farhin release is published.

## What the launcher does

The Farhin Launcher is the same engine as the reviewed Virgil launcher (1.5.14), rebuilt under its own identity:

* A launch password, asked once per launch. Only a salted PBKDF2-SHA256 check (600,000 rounds) is built in, never
  the password; repeated wrong guesses lock the launcher for longer each time.
* Its own program name (`FarhinLauncher`), settings folder (`%APPDATA%\FarhinPatch`), update lock, staging folders,
  and its own RSA-4096 release-signing key. It never reads or changes another launcher's settings or patches.
* Resolves one commit in this repository over HTTPS and pins every download in an update to it. Redirects and
  other repositories are refused.
* Installs only allow-listed game asset types (.adt, .anim, .blp, .bone, .db2, .m2, .ogg, .phys, .skel, .skin, .wdl,
  .wdt, .wmo) plus validated `patch.json`. Executables, scripts and shortcuts are never installed.
* Rejects absolute paths, traversal, alternate data streams, Windows device names, ambiguous names, symbolic
  links and junctions. Sizes are bounded; git blob SHA-1 checks run before each atomic file replacement.
* Writes `patch.json` last, after every asset has been verified. Files you edited yourself are kept.
* Program upgrades are verified against the RSA public key embedded in the app (version, exact size, SHA-256).
  A failed start rolls back to the previous EXE.

The launcher is not Authenticode-signed. If your antivirus reports a threat, keep it blocked and report it;
do not add exclusions.

## Layout

* `patches/<folder>/`: published game assets and `patch.json`
* `index.json`: version manifest
* `updater/`: launcher source and Windows build (`build.ps1 -CompileOnly` for a local build)
* `publisher/`: matching publisher source

See [SECURITY.md](SECURITY.md) for the trust boundary.
