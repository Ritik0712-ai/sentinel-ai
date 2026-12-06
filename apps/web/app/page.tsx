import Link from "next/link";
export default function Home() {
  return (<main>
    <h1>Sentinel AI</h1>
    <p>Detect. Understand. Respond. Application security operations for developers and small SaaS teams.</p>
    <div className="card"><Link href="/signup">Create account</Link> · <Link href="/signin">Sign in</Link></div>
  </main>);
}
