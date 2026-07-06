"use client";

import { useState } from "react";
import { UrlScanForm } from "./UrlScanForm";
import { EmailScanForm } from "./EmailScanForm";

type Tab = "url" | "email";

export function ScanTabs({ onSubmitted }: { onSubmitted: (taskId: string) => void }) {
  const [activeTab, setActiveTab] = useState<Tab>("url");

  return (
    <div className="space-y-4 rounded-lg border border-gray-200 bg-white p-6 shadow-sm">
      <div className="flex gap-2 border-b border-gray-200">
        {(["url", "email"] as const).map((tab) => (
          <button
            key={tab}
            type="button"
            onClick={() => setActiveTab(tab)}
            className={`-mb-px border-b-2 px-3 py-2 text-sm font-medium ${
              activeTab === tab
                ? "border-indigo-600 text-indigo-600"
                : "border-transparent text-gray-500 hover:text-gray-700"
            }`}
          >
            {tab === "url" ? "Scan a URL" : "Paste email text"}
          </button>
        ))}
      </div>

      {activeTab === "url" ? (
        <UrlScanForm onSubmitted={onSubmitted} />
      ) : (
        <EmailScanForm onSubmitted={onSubmitted} />
      )}
    </div>
  );
}
