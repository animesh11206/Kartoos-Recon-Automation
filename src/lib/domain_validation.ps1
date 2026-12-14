# Shared IDN and DNS hostname validation for both Windows host entry points.

function Test-IdnLabelChars {
    # IDNs must contain valid Unicode letter/mark/digit categories; leading
    # combining marks and malformed UTF-16 surrogate pairs are rejected.
    param([string]$Label)

    if ([string]::IsNullOrEmpty($Label) -or $Label.StartsWith('-') -or $Label.EndsWith('-')) {
        return $false
    }

    # Letters, combining marks after the first code point, and decimal digits
    # are valid IDN content; punctuation is limited to the DNS hyphen rules.
    $allowedCats = @(
        [System.Globalization.UnicodeCategory]::UppercaseLetter,
        [System.Globalization.UnicodeCategory]::LowercaseLetter,
        [System.Globalization.UnicodeCategory]::TitlecaseLetter,
        [System.Globalization.UnicodeCategory]::ModifierLetter,
        [System.Globalization.UnicodeCategory]::OtherLetter,
        [System.Globalization.UnicodeCategory]::NonSpacingMark,
        [System.Globalization.UnicodeCategory]::SpacingCombiningMark,
        [System.Globalization.UnicodeCategory]::DecimalDigitNumber
    )
    $markCats = @(
        [System.Globalization.UnicodeCategory]::NonSpacingMark,
        [System.Globalization.UnicodeCategory]::SpacingCombiningMark,
        [System.Globalization.UnicodeCategory]::EnclosingMark
    )

    # PowerShell strings use UTF-16, so supplementary code points must consume
    # a valid surrogate pair as one Unicode character.
    for ($i = 0; $i -lt $Label.Length; ) {
        $ch = $Label[$i]
        $step = 1
        if ([char]::IsSurrogate($ch)) {
            if (-not [char]::IsSurrogatePair($Label, $i)) {
                return $false
            }
            $cat = [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($Label, $i)
            $step = 2
        } else {
            $cp = [int][char]$ch
            if ($cp -lt 0x80) {
                if (-not (($cp -ge 0x41 -and $cp -le 0x5A) -or ($cp -ge 0x61 -and $cp -le 0x7A) -or ($cp -ge 0x30 -and $cp -le 0x39) -or $cp -eq 0x2D)) {
                    return $false
                }
                $i += 1
                continue
            }
            $cat = [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($Label, $i)
        }

        if ($i -eq 0 -and ($markCats -contains $cat)) {
            return $false
        }
        if (-not ($allowedCats -contains $cat)) {
            return $false
        }
        $i += $step
    }

    return $true
}

function ConvertTo-KartoosAsciiLabel {
    # Validate one label and return its canonical ASCII form. Keeping Unicode
    # and Punycode handling here lets the domain check stay a simple loop.
    param(
        [string]$Label,
        [System.Globalization.IdnMapping]$Idn
    )

    if ([string]::IsNullOrEmpty($Label) -or $Label.StartsWith('-') -or $Label.EndsWith('-')) {
        return $null
    }

    $asciiLabelRegex = '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$'
    $isAscii = $true
    for ($index = 0; $index -lt $Label.Length; $index++) {
        if ([int][char]$Label[$index] -ge 0x80) {
            $isAscii = $false
            break
        }
    }

    if ($isAscii) {
        if ($Label.Length -gt 63 -or $Label -notmatch $asciiLabelRegex) {
            return $null
        }

        $asciiLabel = $Label.ToLowerInvariant()
        if (-not $asciiLabel.StartsWith('xn--')) {
            return $asciiLabel
        }
        if ($asciiLabel.Length -le 4) {
            return $null
        }

        try {
            $unicodeLabel = $Idn.GetUnicode($asciiLabel)
            $roundTrip = $Idn.GetAscii($unicodeLabel).ToLowerInvariant()
        } catch {
            return $null
        }
        if ($roundTrip -ne $asciiLabel) {
            return $null
        }

        $containsNonAscii = $false
        for ($index = 0; $index -lt $unicodeLabel.Length; $index++) {
            if ([int][char]$unicodeLabel[$index] -ge 0x80) {
                $containsNonAscii = $true
                break
            }
        }
        if (-not $containsNonAscii -or -not (Test-IdnLabelChars -Label $unicodeLabel)) {
            return $null
        }
        return $asciiLabel
    }

    if ($Label.ToLowerInvariant().StartsWith('xn--') -or -not (Test-IdnLabelChars -Label $Label)) {
        return $null
    }

    try {
        $asciiLabel = $Idn.GetAscii($Label).ToLowerInvariant()
        $unicodeLabel = $Idn.GetUnicode($asciiLabel)
        $roundTrip = $Idn.GetAscii($unicodeLabel).ToLowerInvariant()
    } catch {
        return $null
    }

    if (
        $asciiLabel -ne $roundTrip -or
        $asciiLabel.Length -lt 1 -or
        $asciiLabel.Length -gt 63 -or
        $asciiLabel -notmatch $asciiLabelRegex
    ) {
        return $null
    }
    return $asciiLabel
}

function Test-ValidDomain {
    # Check the whole DNS name after each label has passed canonical IDNA checks.
    param([string]$Domain)

    if ([string]::IsNullOrEmpty($Domain)) {
        return $false
    }
    for ($index = 0; $index -lt $Domain.Length; $index++) {
        $char = $Domain[$index]
        $codePoint = [int][char]$char
        if ([char]::IsWhiteSpace($char) -or $codePoint -lt 0x20 -or $codePoint -eq 0x7F) {
            return $false
        }
    }
    if (-not $Domain.Contains('.') -or $Domain.StartsWith('.') -or $Domain.EndsWith('.') -or $Domain.Contains('..')) {
        return $false
    }

    $idn = New-Object System.Globalization.IdnMapping
    $idn.UseStd3AsciiRules = $true
    $asciiLabels = @()
    foreach ($label in $Domain.Split('.')) {
        $asciiLabel = ConvertTo-KartoosAsciiLabel -Label $label -Idn $idn
        # Invalid helper output is null; valid labels always yield an ASCII name.
        if ($null -eq $asciiLabel) {
            return $false
        }
        $asciiLabels += $asciiLabel
    }

    $asciiDomain = $asciiLabels -join '.'
    if ($asciiLabels.Count -lt 2 -or $asciiDomain.Length -gt 253) {
        return $false
    }

    # ASCII TLDs must be letters; a Punycode TLD must decode to at least one
    # Unicode letter rather than only digits or combining marks.
    $tld = $asciiLabels[$asciiLabels.Count - 1]
    if (-not $tld.StartsWith('xn--')) {
        return $tld -match '^[a-z]{2,63}$'
    }

    try {
        $decodedTld = $idn.GetUnicode($tld)
    } catch {
        return $false
    }
    $letterCats = @(
        [System.Globalization.UnicodeCategory]::UppercaseLetter,
        [System.Globalization.UnicodeCategory]::LowercaseLetter,
        [System.Globalization.UnicodeCategory]::TitlecaseLetter,
        [System.Globalization.UnicodeCategory]::ModifierLetter,
        [System.Globalization.UnicodeCategory]::OtherLetter
    )
    for ($index = 0; $index -lt $decodedTld.Length; ) {
        $category = [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($decodedTld, $index)
        if ($letterCats -contains $category) {
            return $true
        }
        $index += if ([char]::IsSurrogatePair($decodedTld, $index)) { 2 } else { 1 }
    }
    return $false
}