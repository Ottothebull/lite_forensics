# RecentFiles - Downloads (with WhereFroms/quarantine), Trash, staging dirs (/tmp, /Users/Shared, /var/tmp),
# shared file lists (sfl2/sfl3, raw copy), Finder Go-To history, KnowledgeC app usage, Spotlight recently used files
# shellcheck shell=bash
collect_RecentFiles() {
  local u home f st days cut
  [ "$QUICK" = 1 ] && days=7 || days="$BROWSER_DAYS"
  list_user_homes > "$STATE/tmp/homes.txt"
  ds_init Downloads User Path SizeBytes Modified_UTC Created_UTC Quarantine WhereFroms
  ds_init Trash User Path SizeBytes Modified_UTC
  ds_init SharedFileLists User File Modified_UTC SHA256
  ds_init FinderHistory User Key Value
  ds_init SpotlightRecentlyUsed User Path LastUsed_UTC
  while IFS="	" read -r u home; do
    if [ "$HAS_FDA" = 1 ] && [ -d "$home/Downloads" ] && can_read "$home/Downloads" "$home/Downloads ($u)"; then
      ls -t "$home/Downloads" 2>/dev/null | head -500 | while IFS= read -r f; do
        f="$home/Downloads/$f"; st=$(file_stat "$f")
        local wf=""; have mdls && wf=$(mdls -raw -name kMDItemWhereFroms "$f" 2>/dev/null | tr -d '\n' | sed -e 's/^(//' -e 's/)$//' -e 's/  */ /g'); case "$wf" in *null*) wf="" ;; esac
        ds_row Downloads "$u" "$f" "$(echo "$st" | cut -d'|' -f4)" "$(epoch_to_utc "${st%%|*}")" "$(file_birth_utc "$f")" "$(xattr -p com.apple.quarantine "$f" 2>/dev/null)" "$wf"
      done
    elif [ "$HAS_FDA" != 1 ]; then perm_err "$home/Downloads" "skipped: TCC-protected folder (would prompt) - grant Full Disk Access"; fi
    if [ -d "$home/.Trash" ] && ls "$home/.Trash" >/dev/null 2>&1; then
      for f in "$home"/.Trash/* "$home"/.Trash/.[!.]*; do [ -e "$f" ] || continue; st=$(file_stat "$f"); ds_row Trash "$u" "$f" "$(echo "$st" | cut -d'|' -f4)" "$(epoch_to_utc "${st%%|*}")"; done
    elif [ -d "$home/.Trash" ]; then perm_err "$home/.Trash" "not readable (Full Disk Access required)"; fi
    local sfl="$home/Library/Application Support/com.apple.sharedfilelist"
    if [ -d "$sfl" ] && can_read "$sfl" "$sfl ($u)"; then
      find "$sfl" -type f \( -name '*.sfl*' -o -name '*.btm' \) 2>/dev/null | while IFS= read -r f; do
        ds_row SharedFileLists "$u" "$f" "$(file_mtime_utc "$f")" "$(sha256_file "$f")"
        mkdir -p "$CASE/raw/RecentFiles/sharedfilelist/$u"; cp -p "$f" "$CASE/raw/RecentFiles/sharedfilelist/$u/" 2>/dev/null
      done
    fi
    local fp="$home/Library/Preferences/com.apple.finder.plist" k v
    if [ -f "$fp" ]; then for k in GoToField GoToFieldHistory RecentMoveAndCopyDestinations FXConnectToLastURL; do
      v=$(plist_json "$fp" "$k"); [ -n "$v" ] && ds_row FinderHistory "$u" "$k" "$v"; done; fi
    if [ "$QUICK" != 1 ] && [ "$HAS_FDA" = 1 ] && have mdfind; then
      with_timeout 120 mdfind -onlyin "$home" "kMDItemLastUsedDate >= \$time.today(-$days)" 2>/dev/null | head -1000 | while IFS= read -r f; do
        ds_row SpotlightRecentlyUsed "$u" "$f" "$(mdls -raw -name kMDItemLastUsedDate "$f" 2>/dev/null | cut -c1-19 | sed 's/(null)//')"
      done
    fi
  done < "$STATE/tmp/homes.txt"
  tl_from_ds Downloads 4 RecentFiles "Download file modified" "2+7" "=Downloads"
  tl_from_ds SpotlightRecentlyUsed 3 RecentFiles "File last used (Spotlight)" 2 "=kMDItemLastUsedDate"

  ds_init StagingDirs Path SizeBytes Modified_UTC Owner Executable FileType
  local d
  for d in /tmp/ /private/var/tmp/ /Users/Shared/ /private/var/root/.Trash/; do
    [ -d "$d" ] || continue
    find "$d" -xdev -maxdepth 3 -type f -mtime "-$days" 2>/dev/null | grep -v "^$CASE" | head -1000 | while IFS= read -r f; do
      st=$(file_stat "$f"); local ex=no ft=""
      [ -x "$f" ] && ex=yes
      if [ "$ex" = yes ] || case "$f" in *.sh|*.py|*.command|*.scpt|*.dylib|*.pkg|*.dmg|*.app/*) true ;; *) false ;; esac; then ft=$(file -b "$f" 2>/dev/null | cut -c1-80); fi
      ds_row StagingDirs "$f" "$(echo "$st" | cut -d'|' -f4)" "$(epoch_to_utc "${st%%|*}")" "$(echo "$st" | cut -d'|' -f3)" "$ex" "$ft"
      case "$ft" in *Mach-O*|*script*|*executable*) finding Medium RecentFiles "$f ($ft)" "Executable/script in a temporary or shared folder modified in the last $days days" ;; esac
    done
  done
  tl_from_ds StagingDirs 3 RecentFiles "File modified (staging dir)" "1+6" "=find"

  ds_init KnowledgeC Database Start_UTC End_UTC Stream Value
  if [ -n "$SQLITE" ]; then
    cut=$(( $(epoch_now) - days * 86400 - 978307200 ))
    local q="SELECT datetime(ZSTARTDATE+978307200,'unixepoch'), datetime(ZENDDATE+978307200,'unixepoch'), ZSTREAMNAME, ZVALUESTRING FROM ZOBJECT WHERE ZSTREAMNAME IN ('/app/usage','/app/inFocus','/app/webUsage','/display/isBacklit','/device/isLocked','/app/activity') AND ZSTARTDATE > $cut ORDER BY ZSTARTDATE DESC LIMIT $HIST_CAP" db c
    db=/private/var/db/CoreDuet/Knowledge/knowledgeC.db
    if [ -f "$db" ] && can_read "$db" "$db (KnowledgeC - root + Full Disk Access)"; then
      c=$(copy_db "$db" "$STATE/tmp/kc/system") && sq_ds KnowledgeC "$c" "$q" "$db"
    fi
    while IFS="	" read -r u home; do
      db="$home/Library/Application Support/Knowledge/knowledgeC.db"
      [ -f "$db" ] || continue; can_read "$db" "$db ($u)" || continue
      c=$(copy_db "$db" "$STATE/tmp/kc/$u") && sq_ds KnowledgeC "$c" "$q" "$db"
    done < "$STATE/tmp/homes.txt"
    rm -rf "$STATE/tmp/kc"
    tl_from_ds KnowledgeC 2 KnowledgeC "#4" 5 1
  fi
  return 0
}
