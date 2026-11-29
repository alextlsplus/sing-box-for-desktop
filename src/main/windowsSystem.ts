import { win32 } from "node:path";

// Always launch Windows PowerShell by absolute path. A bare "powershell.exe"
// goes through libuv's executable search, which looks in the current working
// directory before PATH, so a planted powershell.exe next to a file the user
// opened (deep link / .bpf association) or an earlier PATH entry would run
// instead of the system binary.
export function windowsPowerShellPath(): string {
  const systemRoot = process.env.SystemRoot ?? process.env.windir ?? "C:\\Windows";
  return win32.join(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
}
