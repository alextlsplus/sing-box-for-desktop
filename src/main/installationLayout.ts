import { app } from "electron";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, win32 } from "node:path";
import { spawnSync } from "node:child_process";

import {
  reportWindowsNativeFallback,
  windowsNativeModule,
  type WindowsRegistryValue,
} from "./windowsNative";
import { windowsPowerShellPath } from "./windowsSystem";

export interface WindowsInstallationLayout {
  applicationDataDirectory: string;
  daemonDataDirectory: string;
}

const installationRegistryPath = String.raw`SOFTWARE\SagerNet\sing-box`;
const installationRegistryValueNames = [
  "LayoutVersion",
  "ApplicationDataDirectory",
  "DaemonDataDirectory",
];
const supportedLayoutVersion = 2;

// The characters .NET's String.IsNullOrWhiteSpace treats as white space. JavaScript's
// \s differs from it: it also matches U+FEFF and does not match U+0085.
const dotNetWhiteSpace = /^[\t\n\v\f\r \u0085\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]*$/u;

function isNullOrWhiteSpace(value: string): boolean {
  return dotNetWhiteSpace.test(value);
}

// [int] in the previous PowerShell implementation: registry integers as they
// are, decimal strings parsed.
function layoutVersionNumber(value: WindowsRegistryValue): number | undefined {
  if (value.kind === "integer" && typeof value.integer === "number") {
    return value.integer;
  }
  if (
    value.kind === "string" &&
    typeof value.text === "string" &&
    /^\s*[+-]?\d+\s*$/u.test(value.text)
  ) {
    return Number(value.text);
  }
  return undefined;
}

function describeRegistryValue(value: WindowsRegistryValue): string {
  if (value.kind === "integer") {
    return String(value.integer);
  }
  if (value.kind === "string") {
    return JSON.stringify(value.text);
  }
  return "(unsupported registry value type)";
}

// GetValue(name, "", DoNotExpandEnvironmentNames): a missing value reads as
// an empty string, anything but REG_SZ / REG_EXPAND_SZ is not a string.
function registryString(value: WindowsRegistryValue | null | undefined): string | undefined {
  if (value === null || value === undefined) {
    return "";
  }
  if (value.kind === "string" && typeof value.text === "string") {
    return value.text;
  }
  return undefined;
}

// The rules the PowerShell script applied to the HKLM installation key.
export function resolveWindowsInstallationLayout(
  values: (WindowsRegistryValue | null)[] | null,
  defaultApplicationDataDirectory: string,
  commonApplicationDataDirectory: string,
): WindowsInstallationLayout {
  const layout: WindowsInstallationLayout = {
    applicationDataDirectory: defaultApplicationDataDirectory,
    daemonDataDirectory: win32.join(commonApplicationDataDirectory, "sing-box-daemon"),
  };
  if (values === null) {
    return layout;
  }
  if (values.length !== installationRegistryValueNames.length) {
    throw new Error("The sing-box installation layout is invalid.");
  }
  const [layoutVersion, applicationDataDirectory, daemonDataDirectory] = values;
  if (layoutVersion === null || layoutVersion === undefined) {
    return layout;
  }
  if (layoutVersionNumber(layoutVersion) !== supportedLayoutVersion) {
    throw new Error(
      `Unsupported sing-box installation layout version: ${describeRegistryValue(layoutVersion)}`,
    );
  }
  const configuredApplicationDataDirectory = registryString(applicationDataDirectory);
  const configuredDaemonDataDirectory = registryString(daemonDataDirectory);
  if (
    configuredApplicationDataDirectory === undefined ||
    configuredDaemonDataDirectory === undefined ||
    isNullOrWhiteSpace(configuredDaemonDataDirectory)
  ) {
    throw new Error("The sing-box installation layout is invalid.");
  }
  if (!isNullOrWhiteSpace(configuredApplicationDataDirectory)) {
    layout.applicationDataDirectory = configuredApplicationDataDirectory;
  }
  layout.daemonDataDirectory = configuredDaemonDataDirectory;
  return layout;
}

const installationLayoutScript = String.raw`
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$registryPath = $env:sing_box_installation_registry_path
$applicationDataDirectory = $env:sing_box_default_application_data_directory
$commonApplicationData = [Environment]::GetFolderPath(
  [Environment+SpecialFolder]::CommonApplicationData
)
$daemonDataDirectory = Join-Path $commonApplicationData "sing-box-daemon"

$registryView = if ([Environment]::Is64BitOperatingSystem) {
  [Microsoft.Win32.RegistryView]::Registry64
} else {
  [Microsoft.Win32.RegistryView]::Registry32
}
$baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
  [Microsoft.Win32.RegistryHive]::LocalMachine,
  $registryView
)
try {
  $installationKey = $baseKey.OpenSubKey($registryPath)
  if ($null -ne $installationKey) {
    try {
      $layoutVersion = $installationKey.GetValue("LayoutVersion", $null)
      if ($null -ne $layoutVersion) {
        if ([int]$layoutVersion -ne 2) {
          throw "Unsupported sing-box installation layout version: $layoutVersion"
        }
        $configuredApplicationDataDirectory = $installationKey.GetValue(
          "ApplicationDataDirectory",
          "",
          [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
        )
        $configuredDaemonDataDirectory = $installationKey.GetValue(
          "DaemonDataDirectory",
          "",
          [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
        )
        if ($configuredApplicationDataDirectory -isnot [string] -or
            $configuredDaemonDataDirectory -isnot [string] -or
            [string]::IsNullOrWhiteSpace($configuredDaemonDataDirectory)) {
          throw "The sing-box installation layout is invalid."
        }
        if (-not [string]::IsNullOrWhiteSpace($configuredApplicationDataDirectory)) {
          $applicationDataDirectory = $configuredApplicationDataDirectory
        }
        $daemonDataDirectory = $configuredDaemonDataDirectory
      }
    } finally {
      $installationKey.Dispose()
    }
  }
} finally {
  $baseKey.Dispose()
}

$result = @{
  applicationDataDirectory = $applicationDataDirectory
  daemonDataDirectory = $daemonDataDirectory
} | ConvertTo-Json -Compress
[System.IO.File]::WriteAllText(
  $env:sing_box_installation_layout_output,
  $result,
  [System.Text.UTF8Encoding]::new($false)
)
`;

export function readWindowsInstallationLayout(
  defaultApplicationDataDirectory: string,
): WindowsInstallationLayout {
  if (process.platform !== "win32" || !app.isPackaged) {
    throw new Error("Windows installation layout is unavailable");
  }
  let values: (WindowsRegistryValue | null)[] | null;
  let commonApplicationDataDirectory: string;
  try {
    const nativeModule = windowsNativeModule();
    commonApplicationDataDirectory = nativeModule.commonApplicationDataDirectory();
    values = nativeModule.readLocalMachineRegistryValues(
      installationRegistryPath,
      installationRegistryValueNames,
    );
  } catch (error) {
    reportWindowsNativeFallback("read the installation layout", error);
    return readWindowsInstallationLayoutWithPowerShell(defaultApplicationDataDirectory);
  }
  return resolveWindowsInstallationLayout(
    values,
    defaultApplicationDataDirectory,
    commonApplicationDataDirectory,
  );
}

function readWindowsInstallationLayoutWithPowerShell(
  defaultApplicationDataDirectory: string,
): WindowsInstallationLayout {
  const powerShellPath = windowsPowerShellPath();
  const temporaryDirectory = mkdtempSync(join(tmpdir(), "sing-box-installation-layout-"));
  const outputPath = join(temporaryDirectory, "layout.json");
  try {
    const result = spawnSync(
      powerShellPath,
      [
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        Buffer.from(installationLayoutScript, "utf16le").toString("base64"),
      ],
      {
        windowsHide: true,
        encoding: "utf-8",
        env: {
          ...process.env,
          sing_box_default_application_data_directory: defaultApplicationDataDirectory,
          sing_box_installation_registry_path: installationRegistryPath,
          sing_box_installation_layout_output: outputPath,
        },
      },
    );
    if (result.error) {
      throw result.error;
    }
    if (result.status !== 0) {
      throw new Error(result.stderr.trim() || "failed to read the installation layout");
    }
    let value: unknown;
    try {
      value = JSON.parse(readFileSync(outputPath, "utf-8"));
    } catch (error) {
      throw new Error("the installation layout returned invalid data", { cause: error });
    }
    if (
      typeof value !== "object" ||
      value === null ||
      typeof (value as Record<string, unknown>).applicationDataDirectory !== "string" ||
      typeof (value as Record<string, unknown>).daemonDataDirectory !== "string"
    ) {
      throw new Error("the installation layout is invalid");
    }
    return value as unknown as WindowsInstallationLayout;
  } finally {
    rmSync(temporaryDirectory, { recursive: true, force: true });
  }
}
