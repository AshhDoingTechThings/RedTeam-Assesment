import { Network } from "lucide-react";

export default function AuthLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-[radial-gradient(ellipse_at_top,#13213d_0%,#0a101c_60%)] px-4">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex items-center justify-center gap-2">
          <div className="flex h-9 w-9 items-center justify-center rounded-md bg-gradient-to-br from-red-600 to-red-800">
            <Network className="h-5 w-5 text-white" />
          </div>
          <div>
            <p className="text-base font-bold tracking-wider">RED TEAM AI</p>
            <p className="text-[10.5px] uppercase tracking-widest text-ink-3">Universal security intelligence</p>
          </div>
        </div>
        {children}
        <p className="mt-6 text-center text-[11px] text-ink-3">
          Assessments run only against assets you own or are authorized to test, within a signed scope.
        </p>
      </div>
    </div>
  );
}
