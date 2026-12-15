// Rust validates this selection before launching Pi and forwards just the allowlisted value.
export function enabled(name: "finish" | "bounds" | "clock" | "timestamps" | "checks" | "assembly"): boolean {
  const selection = process.env.LIA_FEATURES ?? "all";
  return selection === "all" || selection.split(",").includes(name);
}
