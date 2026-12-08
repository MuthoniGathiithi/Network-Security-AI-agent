import { UploadForm } from "@/components/analyze/upload-form";
import { PageHeader } from "@/components/ui/page-header";

export default function AnalyzePage() {
  return (
    <>
      <PageHeader
        title="Analyze"
        description="Upload a packet capture to analyze, or train the model on normal traffic."
      />
      <UploadForm kind="analyze" />
      <UploadForm kind="train" />
    </>
  );
}
