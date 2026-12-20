import Link from 'next/link'
import { SignUp } from '@clerk/nextjs'
import { isClerk } from '@/lib/authMode'
import { BulwarkMark } from '@/components/brand/BulwarkMark'

export default function SignUpPage() {
  return (
    <div className="relative flex min-h-screen flex-col items-center justify-center gap-8 px-4 py-10">
      <div className="flex items-center justify-center gap-3">
        <BulwarkMark size={40} />
        <span
          className="text-ink font-display"
          style={{ fontSize: '20px', fontWeight: 700, letterSpacing: '0.1em' }}
        >
          BULWARK
        </span>
      </div>
      {isClerk ? (
        <SignUp />
      ) : (
        // Local mode has no public sign-up: accounts are created by an admin.
        <div className="bulwark-card text-center" style={{ width: 360, padding: 24 }}>
          <h1 className="text-ink" style={{ fontSize: 18, fontWeight: 700, marginBottom: 8 }}>
            Accounts are created by an administrator
          </h1>
          <p className="text-ink-soft" style={{ fontSize: 14, marginBottom: 20 }}>
            Ask your Bulwark admin to create an account for you, then sign in.
          </p>
          <Link href="/sign-in" className="text-accent-text" style={{ fontSize: 14 }}>
            Back to sign in
          </Link>
        </div>
      )}
    </div>
  )
}
