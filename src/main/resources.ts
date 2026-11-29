import { app } from "electron";
import { join } from "node:path";

export function resourcePath(...segments: string[]): string {
  if (app.isPackaged) {
    return join(process.resourcesPath, ...segments);
  }
  return join(app.getAppPath(), "resources", ...segments);
}

// Windows: without an explicit icon Electron only relies on the window class
// icon taken from the executable, so WM_GETICON returns null; a blank taskbar
// button was reported on Windows 11 25H2 (SagerNet/sing-box#4578). Passing the
// icon makes Electron set it on the window itself (WM_SETICON).
export function windowIcon(): string | undefined {
  if (process.platform === "linux") {
    return resourcePath("icons", "512x512.png");
  }
  if (process.platform === "win32") {
    return resourcePath("icon.ico");
  }
  return undefined;
}
