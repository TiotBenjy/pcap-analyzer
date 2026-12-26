#!/usr/bin/env pwsh
# NetSift — pilote de la toolchain conteneurisée pour Windows (PowerShell).
# Equivalent de x.sh. Docker Desktop ou Podman requis ; aucune toolchain Rust/Node sur l'hote.
#
#   ./x.ps1 image | check | test | cargo <args> | npm <args> | dev | shots [vue] | report-shots | desktop | shell
#   ./x.ps1 deny [checks] | geoip | cliff [args] | licenses [--check]
#   ./x.ps1 clean [--dry-run] [--all [--yes]] [--images]
#                                      nettoie le cache de build, memes regles que ./x.sh clean
#   ./x.ps1 -C <dir> <sous-commande>   execute avec <dir> comme racine (worktree)
#
# Variables d'env : ENGINE=docker|podman, NETSIFT_UI_PORT, NETSIFT_API_PORT, REBUILD=1, NO_SCCACHE=1,
#                   NETSIFT_DENY_OFFLINE=1, NETSIFT_UI_TIMEOUT=<s> (check, deny : voir x.sh)
[CmdletBinding()]
param(
  [string]$C = "",
  [Parameter(Position=0)][string]$Cmd = "help",
  [Parameter(Position=1, ValueFromRemainingArguments=$true)][string[]]$Rest = @()
)
$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$WorkDir = if ($C) { (Resolve-Path $C).Path } else { $Root }
$Image = "netsift-dev:latest"
$CacheVol = "netsift-cache"

function Get-Engine {
  if ($env:ENGINE) { return $env:ENGINE }
  if (Get-Command podman -ErrorAction SilentlyContinue) { return "podman" }
  if (Get-Command docker -ErrorAction SilentlyContinue) { return "docker" }
  throw "Ni podman ni docker n'est installe."
}
# `help` needs no container engine, nor `clean` in local mode (NETSIFT_CACHE_ROOT, tests: the
# "volume" is a plain directory of the host), as in x.sh.
$Engine = $env:ENGINE
if (-not ($Cmd -eq "help" -or ($Cmd -eq "clean" -and $env:NETSIFT_CACHE_ROOT))) { $Engine = Get-Engine }

# Slug of a checkout path, naming its target dir in the cache volume (formula of x.ps1, never to
# change: existing targets are found by this name).
function Get-Slug([string]$Path) {
  (Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($Path))) -Algorithm SHA1).Hash.Substring(0,12).ToLower()
}
function Slug { Get-Slug $WorkDir }

# Marker written in the target before every command, like CACHE_ORIGIN_MARK of scripts/lib/cache.sh
# (same file, same fields: `./x.ps1 clean` recognises an orphan by it), without double quotes:
# Windows PowerShell 5.1 mangles them in native arguments. scripts/tests/cache.sh runs both and
# compares the markers they write.
$OriginMark = '{ _ns_tmp=$CARGO_TARGET_DIR/.origin.$$.$RANDOM; mkdir -p $CARGO_TARGET_DIR && printenv NETSIFT_ORIGIN >/dev/null && { printf path=; printenv NETSIFT_ORIGIN; printf ''last_used=%s\n'' $(date -u +%Y-%m-%dT%H:%M:%SZ); } > $_ns_tmp && mv -f $_ns_tmp $CARGO_TARGET_DIR/.origin; } 2>/dev/null || true; unset _ns_tmp; '

function Ensure-CacheVol { & $Engine volume inspect $CacheVol *> $null; if ($LASTEXITCODE -ne 0) { & $Engine volume create $CacheVol | Out-Null } }
function Image-Exists { & $Engine image inspect $Image *> $null; return ($LASTEXITCODE -eq 0) }
function Build-Image {
  Write-Host ">> Construction de l'image $Image avec $Engine (premiere fois : ~10 min)..."
  & $Engine build -t $Image -f "$Root/docker/Dockerfile" $Root
  if ($LASTEXITCODE -ne 0) { throw "Echec du build de l'image" }
}
function Ensure-Image { if ($env:REBUILD -eq "1" -or -not (Image-Exists)) { Build-Image } }

function Run-In {
  param([string[]]$Extra, [string]$Script, [switch]$Tty)
  Ensure-Image; Ensure-CacheVol
  $scc = if ($env:NO_SCCACHE -eq "1") { "" } else { "sccache" }
  $ttyFlag = if ($Tty) { @("-it") } else { @() }
  # Docker Desktop (Windows) : pas de mapping UID necessaire (gere par le VM). Podman : keep-id si dispo.
  $userArgs = @()
  if ($Engine -eq "podman") { $userArgs = @("--userns=keep-id") }
  $dockerArgs = @("run","--rm") + $ttyFlag + $userArgs + @(
    "-v","${WorkDir}:/work:z",
    "-v","${CacheVol}:/cache:z",
    "-e","CARGO_TARGET_DIR=/cache/target/$(Slug)",
    "-e","CARGO_HOME=/cache/cargo",
    "-e","SCCACHE_DIR=/cache/sccache",
    # sccache evince lui-meme ses entrees les plus anciennes au-dela de ce plafond (defaut 10 GiB) ;
    # 5 GiB suffisent aux dependances du workspace et laissent de la place aux targets.
    "-e","SCCACHE_CACHE_SIZE=5G",
    "-e","RUSTC_WRAPPER=$scc",
    "-e","npm_config_cache=/cache/npm",
    "-e","PLAYWRIGHT_BROWSERS_PATH=/usr/local/pw-browsers",
    "-e","HOME=/tmp/home",
    "-e","NETSIFT_ORIGIN=$WorkDir",
    "-w","/work"
  ) + $Extra + @($Image,"bash","-lc",($OriginMark + $Script))
  & $Engine @dockerArgs
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

function UiPort  { if ($env:NETSIFT_UI_PORT)  { $env:NETSIFT_UI_PORT }  else { 5173 + ([Convert]::ToInt32((Slug).Substring(0,2),16) % 40) } }
function ApiPort { if ($env:NETSIFT_API_PORT) { $env:NETSIFT_API_PORT } else { 7878 + ([Convert]::ToInt32((Slug).Substring(0,2),16) % 40) } }

# --- Build cache hygiene (./x.ps1 clean) --------------------------------------------------
# Same rules, options and report as `./x.sh clean` (selection: cache_select of scripts/lib/cache.sh).
# Decisions are taken on the host, which alone knows whether a checkout path still exists; listing,
# sizes and deletions are done by scripts/ct/cache.sh in a container that mounts the cache volume.
# The internal options of scripts/wt.sh (--auto, --worktree) stay in x.sh.

# Targets without .origin marker (older x.sh/x.ps1) are never deleted if used in the last 2 hours.
$CacheGraceS = 7200
$OnWindows = ($env:OS -eq "Windows_NT")

function Fail([string]$Message, [int]$Code = 1) { [Console]::Error.WriteLine($Message); exit $Code }

# Lines printed by scripts/ct/cache.sh <command>; $LASTEXITCODE is its exit status.
function Invoke-CacheCt([string[]]$CtArgs) {
  if ($env:NETSIFT_CACHE_ROOT) {
    $env:CACHE_ROOT = $env:NETSIFT_CACHE_ROOT
    try { $out = & bash "$Root/scripts/ct/cache.sh" @CtArgs } finally { Remove-Item Env:CACHE_ROOT -ErrorAction SilentlyContinue }
  } else {
    $userArgs = @(if ($Engine -eq "podman") { "--userns=keep-id" })
    # The script is mounted read-only (LF endings, .gitattributes) rather than piped to `bash -s` as
    # x.sh does: PowerShell would end the piped text with CRLF. --entrypoint bash: neither sccache
    # nor creation of /cache/target/root by entrypoint.sh.
    $out = & $Engine run --rm @userArgs --entrypoint bash -v "${CacheVol}:/cache:z" `
      -v "${Root}/scripts/ct:/netsift-ct:ro,z" $Image /netsift-ct/cache.sh @CtArgs
  }
  return @($out | Where-Object { $_ })
}

# Absolute path of this host: a target last used from another system (WSL, a Linux checkout
# sharing the volume of Docker Desktop) is never judged from here.
function Test-HostPath([string]$Path) {
  if ($OnWindows) { return $Path -match '^([A-Za-z]:[\\/]|\\\\)' }
  return $Path.StartsWith("/")
}

# Slugs of every checkout of the repository (main checkout and worktrees), with the formulas of
# x.ps1 and x.sh (sha1 of the path followed by a newline).
function Get-LiveSlugs {
  $lines = @(& git -C $Root worktree list --porcelain 2>$null)
  if ($LASTEXITCODE -ne 0) { $lines = @() }
  $paths = @($Root, $WorkDir) + @($lines | Where-Object { $_.StartsWith("worktree ") } |
    ForEach-Object { [IO.Path]::GetFullPath($_.Substring(9)) })
  foreach ($p in $paths) {
    Get-Slug $p
    (Get-FileHash -InputStream ([IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes("$p`n"))) -Algorithm SHA1).Hash.Substring(0,12).ToLower()
  }
}

# One decision per listed target, rules of cache_select (scripts/lib/cache.sh), in the same order.
function Select-Cache([string]$Mode, [long]$Now, [string[]]$Live, [string[]]$Listing) {
  foreach ($row in $Listing) {
    $f = @($row -split "`t") + @("", "", "", "", "")
    $name = $f[0]; $origin = $f[1]; $locked = $f[3]; $mtime = $f[4]
    if (-not $name) { continue }
    $verdict, $reason = if ($name -cnotmatch '^[0-9a-f]{12}$') { "keep", "unmanaged" }
      elseif ($locked -eq "1") { "keep", "in-use" }
      elseif ($Mode -eq "all") { "delete", "all" }
      elseif ($origin -and -not (Test-HostPath $origin)) { "keep", "foreign" }
      elseif ($origin -and (Test-Path -LiteralPath $origin)) { "keep", "origin-exists" }
      elseif ($origin) { "delete", "origin-gone" }
      elseif ($Live -contains $name) { "keep", "live-worktree" }
      elseif ($mtime -match '^\d+$' -and ($Now - [long]$mtime) -lt $CacheGraceS) { "keep", "recent" }
      else { "delete", "unknown" }
    [pscustomobject]@{ Verdict = $verdict; Name = $name; Reason = $reason; Origin = $origin; LastUsed = $f[2] }
  }
}

function Format-Size($Bytes) {
  $b = [double]$Bytes; $units = "B", "KiB", "MiB", "GiB", "TiB"; $i = 0
  while ($b -ge 1024 -and $i -lt 4) { $b /= 1024; $i++ }
  if ($i -eq 0) { return "$([long]$b) B" }
  return [string]::Format([Globalization.CultureInfo]::InvariantCulture, "{0:0.0} {1}", $b, $units[$i])
}

function Get-ReasonLabel([string]$Reason) {
  switch ($Reason) {
    "origin-gone" { "chemin disparu" }
    "unknown" { "sans marqueur, aucun worktree" }
    "all" { "--all" }
    "origin-exists" { "actif" }
    "live-worktree" { "worktree actif, sans marqueur" }
    "recent" { "recent, sans marqueur" }
    "in-use" { "build en cours" }
    "unmanaged" { "non gere" }
    "foreign" { "autre systeme" }
    default { $Reason }
  }
}

function Invoke-Clean([string[]]$Options) {
  $dry = $false; $all = $false; $yes = $false; $images = $false
  foreach ($o in $Options) {
    switch -CaseSensitive ($o) {
      { $_ -in "-n", "--dry-run" } { $dry = $true; break }
      "--all" { $all = $true; break }
      { $_ -in "-y", "--yes" } { $yes = $true; break }
      "--images" { $images = $true; break }
      default { Fail "x.ps1 clean: option inconnue : $o (--dry-run, --all [--yes], --images)" 2 }
    }
  }
  # --all also empties the targets of live worktrees: explicit confirmation.
  if ($all -and -not $dry -and -not $yes -and [Console]::IsInputRedirected) {
    Fail "x.ps1 clean: --all supprime aussi les targets des worktrees actifs ; sans terminal, ajouter --yes" 2
  }

  # No image build nor volume creation to clean.
  if (-not $env:NETSIFT_CACHE_ROOT) {
    & $Engine volume inspect $CacheVol *> $null
    if ($LASTEXITCODE -ne 0) { Write-Host ">> Volume $CacheVol absent : rien a nettoyer."; return }
    if (-not (Image-Exists)) { Fail "x.ps1 clean: image $Image absente (./x.ps1 image), ou supprimer le volume : $Engine volume rm $CacheVol" }
  }

  # Listing; without --dry-run, also purges the leftovers of interrupted deletions (.trash-*).
  $ctArgs = if ($dry) { @("list") } else { @("list", "--purge") }
  $raw = @(Invoke-CacheCt $ctArgs)
  if ($LASTEXITCODE -ne 0) { Fail "x.ps1 clean: echec du listage du cache (code $LASTEXITCODE)" }
  $trash = @($raw | Where-Object { $_.StartsWith("#trash") })
  $listing = @($raw | Where-Object { -not $_.StartsWith("#trash") })

  $mode = if ($all) { "all" } else { "orphans" }
  $decisions = @(Select-Cache $mode ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) @(Get-LiveSlugs) $listing)
  $doomed = @($decisions | Where-Object { $_.Verdict -eq "delete" })
  $freed = [long]0; $failed = $false

  # Leftovers of interrupted deletions: counted in the freed (or freeable) space.
  foreach ($t in $trash) {
    $f = @($t -split "`t") + @("", "", "", "")
    $size = if ($f[2] -match '^\d+$') { [long]$f[2] } else { [long]0 }
    switch ($f[3]) {
      "purged" { $freed += $size; Write-Host ">> Cache : reste de suppression $($f[1]) purge ($(Format-Size $size))" }
      "pending" { $freed += $size; Write-Host ">> Reste de suppression a purger : $($f[1]) ($(Format-Size $size))" }
      default { $failed = $true; [Console]::Error.WriteLine("x.ps1 clean: impossible de purger $($f[1])") }
    }
  }

  if ($doomed.Count -gt 0 -and $all -and -not $dry -and -not $yes) {
    $answer = Read-Host ">> --all : $($doomed.Count) target(s) a supprimer, worktrees actifs compris ($(($doomed.Name) -join ' ')). Continuer ? [o/N]"
    if ($answer -notmatch '^[oOyY]') { Write-Host ">> Abandon, rien n'est supprime."; exit 1 }
  }

  if ($doomed.Count -gt 0) {
    if ($dry) {
      $out = @(Invoke-CacheCt (@("sizes") + $doomed.Name))
      if ($LASTEXITCODE -ne 0) { Fail "x.ps1 clean: echec du calcul des tailles" }
      Write-Host ">> Targets a supprimer (--dry-run, rien n'est supprime) :"
      foreach ($line in $out) {
        $name, $size = $line -split "`t", 2
        $d = $doomed | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        $freed += [long]$size
        $origin = if ($d.Origin) { $d.Origin } else { "-" }
        Write-Host ("   {0}  {1,10}  {2,-30} {3} {4}" -f $name, (Format-Size $size), (Get-ReasonLabel $d.Reason), $origin, $d.LastUsed)
      }
    } else {
      $out = @(Invoke-CacheCt (@("rm") + @($doomed | ForEach-Object { "$($_.Name)@$($_.LastUsed)" })))
      $rc = $LASTEXITCODE
      foreach ($line in $out) {
        $verdict, $name, $size = $line -split "`t", 3
        $d = $doomed | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        switch ($verdict) {
          "deleted" {
            $freed += [long]$size
            $suffix = if ($d.Origin) { " : $($d.Origin)" } else { "" }
            Write-Host ">> Cache : target $name supprime ($(Format-Size $size), $(Get-ReasonLabel $d.Reason)$suffix)"
          }
          "failed" { $failed = $true; [Console]::Error.WriteLine("x.ps1 clean: target $name renomme mais non supprime (purge au prochain clean)") }
          "skipped" { Write-Host ">> Cache : target $name conserve ($size)" }
        }
      }
      if ($rc -ne 0) {
        [Console]::Error.WriteLine("x.ps1 clean: le conteneur de suppression a echoue (code $rc), lot peut-etre incomplet")
        $failed = $true
      }
    }
  }

  if ($images) {
    if (-not $Engine) { Fail "x.ps1 clean: --images requiert docker ou podman" }
    if ($dry) {
      Write-Host ">> Images sans tag qui seraient supprimees ($Engine image prune -f) :"
      & $Engine images --filter dangling=true
    } else {
      Write-Host ">> Images sans tag ($Engine image prune -f ; jamais une image taguee ni utilisee) :"
      & $Engine image prune -f
    }
  }

  # Report: freed space and occupation of the volume by category.
  $usage = @(Invoke-CacheCt @("usage"))
  if ($LASTEXITCODE -ne 0) { Fail "x.ps1 clean: echec du calcul de l'occupation" }
  Write-Host ""
  if ($dry) { Write-Host "Liberable : $(Format-Size $freed)" } else { Write-Host "Libere : $(Format-Size $freed)" }
  Write-Host "Occupation du volume ${CacheVol} :"
  $total = [long]0; $avail = $null; $fsize = $null
  foreach ($line in $usage) {
    $key, $bytes = $line -split "`t", 2
    if ($key -eq "fs-avail") { $avail = $bytes; continue }
    if ($key -eq "fs-size") { $fsize = $bytes; continue }
    if (-not $key -or $key.StartsWith("fs-")) { continue }
    $label = ""
    if ($key.StartsWith("target/")) {
      $name = $key.Substring(7)
      $d = $decisions | Where-Object { $_.Name -eq $name } | Select-Object -First 1
      if ($name -eq "tools") { $label = "outils compiles (conserve)" }
      elseif ($d -and $d.Verdict -eq "delete") { $label = "a supprimer : $(if ($d.Origin) { $d.Origin } else { 'sans marqueur' })" }
      elseif ($d) { $label = "$(Get-ReasonLabel $d.Reason)$(if ($d.Origin) { " : $($d.Origin)" })" }
    } elseif ($key -eq "sccache") { $label = "plafond 5G, eviction automatique" }
    elseif ($key -eq "tools") { $label = "git-cliff (conserve)" }
    $total += [long]$bytes
    Write-Host (("  {0,-20} {1,10}" -f $key, (Format-Size $bytes)) + $(if ($label) { "  $label" } else { "" }))
  }
  Write-Host ("  {0,-20} {1,10}" -f "total", (Format-Size $total))
  if ($avail) { Write-Host "Libre sur le systeme de fichiers du volume : $(Format-Size $avail) / $(Format-Size $fsize)" }
  if ($failed) { exit 1 }
}

$r = ($Rest -join " ")
switch ($Cmd) {
  "image"     { $env:REBUILD="1"; Build-Image }
  "shell"     { Run-In @() "bash" -Tty }
  "run"       { Run-In @() $r -Tty }
  "cargo"     { Run-In @() "cargo $r" -Tty }
  "test"      { Run-In @() "cargo nextest run $r" -Tty }
  "clippy"    { Run-In @() "cargo clippy --workspace --all-targets --all-features -- -D warnings $r" -Tty }
  "fmt"       { Run-In @() "cargo fmt --all $r" -Tty }
  "deny"      { Run-In @("-e","NETSIFT_DENY_OFFLINE") "bash scripts/ct/deny.sh $r" -Tty }
  "npm"       { Run-In @() "cd ui && npm $r" -Tty }
  "ui"        { Run-In @() "cd ui && npm run $r" -Tty }
  # Same gate as x.sh check: one script for both (scripts/ct/check.sh).
  "check"     { Run-In @("-e","NETSIFT_DENY_OFFLINE","-e","NETSIFT_UI_TIMEOUT") "bash scripts/ct/check.sh" }
  "dev" {
    $up = UiPort; $ap = ApiPort
    Write-Host ">> UI  : http://localhost:$up"
    Write-Host ">> API : http://localhost:$ap (loopback)"
    $extra = @("-p","127.0.0.1:${up}:${up}","-p","127.0.0.1:${ap}:${ap}",
               "-e","NETSIFT_UI_PORT=$up","-e","NETSIFT_API_PORT=$ap",
               "-v","${Root}/captures:/captures:ro,z")
    Run-In $extra "bash scripts/ct/dev.sh" -Tty
  }
  "shots"     { Run-In @() "bash scripts/ct/shots.sh $r" }
  "report-shots" { Run-In @() "bash scripts/ct/report-shots.sh" }
  "desktop"   { Run-In @() "bash scripts/ct/desktop.sh linux" }
  "geoip"     { Run-In @() "bash scripts/ct/geoip.sh" }
  "licenses"  { Run-In @() "bash scripts/ct/licenses.sh $r" }
  # git-cliff : depuis le checkout racine seulement (un worktree a besoin du montage git de x.sh).
  "cliff"     { Run-In @() "bash scripts/ct/cliff.sh $r" }
  "clean"     { Invoke-Clean $Rest }
  default     { Get-Content "$Root/x.ps1" | Select-Object -Skip 2 -First 10 | ForEach-Object { $_ -replace '^#\s?','' } }
}
