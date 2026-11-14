!macro NSIS_HOOK_POSTINSTALL
  ; Datasets are no longer downloaded at install time. The previous step pulled a
  ; packaged release from GitHub; that is removed. Security/ML datasets are now
  ; fetched on demand, directly from Hugging Face (and other official sources),
  ; from inside the app: Account -> Setup Agent -> Security datasets. This keeps
  ; the installer lean and offline-friendly and avoids an install-time network
  ; dependency on a code-hosting release.
!macroend
