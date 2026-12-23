declare module 'snarkjs' {
  export const groth16: {
    fullProve(
      input: Record<string, string | bigint | number>,
      wasmFile: string | Uint8Array,
      zkeyFile: string | Uint8Array
    ): Promise<{
      proof: {
        pi_a: string[];
        pi_b: string[][];
        pi_c: string[];
        protocol: string;
        curve: string;
      };
      publicSignals: string[];
    }>;
    verify(
      verificationKey: Record<string, unknown>,
      publicSignals: string[],
      proof: {
        pi_a: string[];
        pi_b: string[][];
        pi_c: string[];
        protocol: string;
        curve: string;
      }
    ): Promise<boolean>;
  };
}

declare module 'circomlibjs' {
  export function buildPoseidon(): Promise<{
    (inputs: Array<bigint | string | number>): Uint8Array;
    F: {
      toString(val: Uint8Array, radix?: number): string;
      toObject(val: Uint8Array): bigint;
    };
  }>;
}
