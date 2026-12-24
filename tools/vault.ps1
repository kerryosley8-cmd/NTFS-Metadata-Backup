#requires -Version 7.4
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Seal','Verify','Open')][string]$Mode,
    [Parameter(Mandatory)][string]$File,
    [string]$Output,
    [Security.SecureString]$Password
)
$ErrorActionPreference='Stop'
if (!('NtfsRecoveryEnvelope' -as [type])) {
Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Security;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
public static class NtfsRecoveryEnvelope {
    const int Header=36, Tag=16, Limit=16*1024*1024;
    static readonly byte[] Magic=System.Text.Encoding.ASCII.GetBytes("NTFSKEY1");
    static byte[] Key(SecureString password,byte[] blob) {
        if(password.Length<12) throw new ArgumentException("Use at least 12 characters");
        IntPtr ptr=Marshal.SecureStringToGlobalAllocUnicode(password);
        var chars=new char[password.Length];
        try {
            Marshal.Copy(ptr,chars,0,chars.Length);
            return Rfc2898DeriveBytes.Pbkdf2(chars.AsSpan(),blob.AsSpan(8,16),600000,HashAlgorithmName.SHA256,32);
        } finally { Array.Clear(chars,0,chars.Length); Marshal.ZeroFreeGlobalAllocUnicode(ptr); }
    }
    static void Decrypt(AesGcm cipher,byte[] blob,byte[] plain) {
        cipher.Decrypt(blob.AsSpan(24,12),blob.AsSpan(Header,plain.Length),blob.AsSpan(Header+plain.Length,Tag),plain,blob.AsSpan(0,Header));
    }
    public static void Run(string mode,string source,string output,SecureString password) {
        bool seal=mode=="Seal";
        using var input=new FileStream(source,FileMode.Open,FileAccess.Read,FileShare.Read);
        long n=input.Length-(seal ? 0 : Header+Tag);
        if(n<=0 || n>Limit) throw new InvalidDataException("Invalid material size");
        var plain=new byte[n];
        var blob=new byte[n+Header+Tag];
        byte[] key=null;
        try {
            if(seal) {
                input.ReadExactly(plain);
                Magic.CopyTo(blob,0);
                RandomNumberGenerator.Fill(blob.AsSpan(8,28));
            } else {
                input.ReadExactly(blob);
                if(!blob.AsSpan(0,8).SequenceEqual(Magic)) throw new InvalidDataException("Invalid envelope");
            }
            key=Key(password,blob);
            using var cipher=new AesGcm(key,Tag);
            if(seal) cipher.Encrypt(blob.AsSpan(24,12),plain,blob.AsSpan(Header,plain.Length),blob.AsSpan(Header+plain.Length,Tag),blob.AsSpan(0,Header));
            else Decrypt(cipher,blob,plain);
            if(mode=="Verify") return;
            string temp=output+".partial";
            using(var file=new FileStream(temp,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None)) {
                byte[] bytes=seal ? blob : plain;
                file.Write(bytes);
                file.Flush(true);
                file.Position=0;
                var check=new byte[bytes.Length];
                try {
                    file.ReadExactly(check);
                    if(!CryptographicOperations.FixedTimeEquals(bytes,check)) throw new IOException("Readback mismatch");
                    if(seal) Decrypt(cipher,check,plain);
                } finally { CryptographicOperations.ZeroMemory(check); }
            }
            File.Move(temp,output);
        } finally {
            CryptographicOperations.ZeroMemory(plain);
            if(key!=null) CryptographicOperations.ZeroMemory(key);
        }
    }
}
"@
}
if (!$Password) {$Password=Read-Host 'Recovery passphrase' -AsSecureString}
$src=[IO.Path]::GetFullPath($File,(Get-Location).Path)
$dest=''
if ($Mode -ne 'Verify') {
    if (!$Output) {throw 'Specify a new output file'}
    $dest=[IO.Path]::GetFullPath($Output,(Get-Location).Path)
    if ([IO.Path]::Exists($dest) -or [IO.Path]::GetFileName($dest).Contains(':')) {throw 'Expected a new output file'}
}
[NtfsRecoveryEnvelope]::Run([cultureinfo]::InvariantCulture.TextInfo.ToTitleCase($Mode.ToLowerInvariant()),$src,$dest,$Password)
[pscustomobject]@{Mode=$Mode;Verified=$true}
