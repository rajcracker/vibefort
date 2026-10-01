export type Severity = "critical" | "high" | "medium" | "low";
export type Category = "security" | "tests" | "data" | "deployment" | "performance";

export interface Finding {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  why: string;
  fix: string;
  file?: string;
  line?: number;
}

export interface ScannerRun {
  name: string;
  status: "ran" | "skipped" | "failed";
  note?: string;
  findings: Finding[];
}

export interface ScanContext {
  root: string;
  files: SourceFile[];
  pkg: Record<string, any> | null;
}

export interface SourceFile {
  /** path relative to root, forward slashes */
  rel: string;
  abs: string;
  content: string;
}

export type Check = (ctx: ScanContext) => Finding[];
