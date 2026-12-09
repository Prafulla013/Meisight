export interface Preset {
  label: string;
  url: string;
}

export const safePresets: Preset[] = [
  {
    label: "Python",
    url: "https://www.python.org",
  },
  {
    label: "GitHub",
    url: "https://github.com",
  },
  {
    label: "Mozilla",
    url: "https://www.mozilla.org",
  },
  {
    label: "Wikipedia",
    url: "https://www.wikipedia.org",
  },
];

export const suspiciousPresets: Preset[] = [
  {
    label: "Lookalike sign-in",
    url: "http://paypa1-secure-login.example/verify/account",
  },
  {
    label: "The @ trick",
    url: "https://github.com@download-update.example/GitHubDesktopSetup.exe",
  },
  {
    label: "Punycode Apple",
    url: "http://xn--pple-43d.example/id",
  },
  {
    label: "Cracked installer",
    url: "http://free-crack-installer-download.example/setup.exe",
  },
];
