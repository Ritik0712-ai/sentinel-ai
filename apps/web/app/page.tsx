import { LandingNavbar } from "../components/landing/LandingNavbar";
import { HeroAndProblem } from "../components/landing/HeroAndProblem";
import { WorkflowAndFeatures } from "../components/landing/WorkflowAndFeatures";
import { AiAndSecurityShowcase } from "../components/landing/AiAndSecurityShowcase";
import { WalkthroughUseCasesSdk } from "../components/landing/WalkthroughUseCasesSdk";
import { ArchitectureMetricsFaqFooter } from "../components/landing/ArchitectureMetricsFaqFooter";

export const metadata = {
  title: "Sentinel AI — Detect. Understand. Respond. | AI-Native Application Security",
  description:
    "Application-aware security telemetry, 15 deterministic detection rules, local Hybrid RAG + AI Copilot intelligence, and human-approved policy-governed containment.",
};

export default function HomePage() {
  return (
    <div className="lp-root">
      <LandingNavbar />
      <main style={{ maxWidth: "none", margin: 0, padding: 0 }}>
        <HeroAndProblem />
        <WorkflowAndFeatures />
        <AiAndSecurityShowcase />
        <WalkthroughUseCasesSdk />
        <ArchitectureMetricsFaqFooter />
      </main>
    </div>
  );
}
