import Link from "next/link";

export default function Home() {
  return (
    <section>
      <h1>Lab store</h1>
      <p>Orders earn cashback once their payment settles. Pro workspaces unlock exports.</p>
      <ul>
        <li><Link href="/orders">Your orders</Link></li>
        <li><Link href="/workspaces">Your workspaces</Link></li>
      </ul>
    </section>
  );
}
