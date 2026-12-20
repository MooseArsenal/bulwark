import { SignUp } from '@clerk/nextjs'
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
      <SignUp />
    </div>
  )
}
