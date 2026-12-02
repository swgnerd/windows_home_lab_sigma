# Extract original capture windows and their separately labelled reference inputs.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$dir=[IO.Directory]::CreateDirectory((Join-Path $root 'data/normalized/secondary-backend')).FullName
$tmp=Join-Path $dir ('train-'+[guid]::NewGuid().ToString('N')+'.tmp')
$dest=Join-Path $dir 'train-events.jsonl'
$runs=@(Import-Csv (Join-Path $root 'data/labels/runs.csv') -Encoding UTF8|Where-Object {$_.dataset -eq 'train' -and $_.execution_status -eq 'success'})
$writer=[IO.StreamWriter]::new($tmp,$false,[Text.UTF8Encoding]::new($false))
try {
    foreach($r in $runs){
        $exp=Join-Path $root ("data/raw/"+$r.run_id+"/export")
        foreach ($f in Get-ChildItem -LiteralPath $exp -File -Filter '*.evtx'){
            $hash=(Get-FileHash $f.FullName).Hash
            try{
                Get-WinEvent -Path $f.FullName -Oldest -ErrorAction Stop | ForEach-Object {
                    $xml=[xml]$_.ToXml()
                    $fields=[ordered]@{}
                    foreach($n in $xml.Event.EventData.Data){
                        if ($n -is [System.Xml.XmlElement] -and $n.HasAttribute('Name')) {$fields[$n.GetAttribute('Name')]=$n.InnerText}
                    }
                    $row=[ordered]@{run_id=$r.run_id;export_file=$f.Name;export_sha256=$hash;EventRecordID=[long]$_.RecordId
                        Channel=$_.LogName;EventID=$_.Id;Computer=$_.MachineName;Provider_Name=$_.ProviderName
                        SystemTime=$xml.Event.System.TimeCreated.SystemTime
                        ExecutionProcessID=$xml.Event.System.Execution.ProcessID;ExecutionThreadID=$xml.Event.System.Execution.ThreadID;EventData=$fields}
                    $writer.WriteLine(($row|ConvertTo-Json -Depth 4 -Compress))
                }
            }catch{if($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*'){throw}}
        }
    }
    $writer.Dispose()
    if([IO.File]::Exists($dest)){[IO.File]::Replace($tmp,$dest,[NullString]::Value)}else{[IO.File]::Move($tmp,$dest)}
}finally{$writer.Dispose();if([IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)}}
Write-Output $dest
